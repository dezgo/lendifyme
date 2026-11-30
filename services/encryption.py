# services/encryption.py
"""
Loan encryption utilities.

Encryption keys are derived from the user's password (PBKDF2-HMAC-SHA256, OWASP
2023 iterations). Each loan has its own data encryption key (DEK), which is
wrapped with the user's password and optionally with a recovery phrase.

What this does and doesn't promise: the database on its own can't be read. The
server stores no key it can use by itself, with two deliberate exceptions:
  - the borrower link carries the loan's DEK, so the database keeps only a
    SHA-256 fingerprint of it (hash_borrower_token) for looking loans up;
  - a lender can opt a loan into automatic payment emails, which keeps that
    loan's DEK wrapped with the server key (wrap_dek_for_server), because those
    emails go out while nobody is logged in.
While a user is logged in, the server necessarily unlocks their loans to render
pages, so this is not zero-knowledge. Secrets kept in the login cookie are
encrypted with the server key (helpers/session_helpers.py).
"""

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
import os
import secrets
import base64
import hashlib


# ============================================================================
# Human-friendly Master Recovery Phrase (6-word mnemonic)
# ============================================================================

# Minimal fallback list so the function still works if the BIP39 file is missing.
# Strongly recommended: place a 2048-word BIP39 English list in the same folder
# as this file named "bip39_english.txt" (one word per line).
# Example source: https://github.com/bitcoin/bips/blob/master/bip-0039/english.txt
_FALLBACK_WORDLIST = [
    "able","about","above","abuse","access","accident","account","achieve","across","action",
    "active","actor","adapt","add","adjust","admit","adult","advance","advice","aerobic",
    "affair","afford","afraid","after","again","agency","agenda","agent","agree","ahead",
    "aim","air","airport","alarm","album","alert","alien","align","alike","alive",
    "allow","almost","alone","along","aloud","alpha","alter","always","amazing","ambition",
    "amount","amuse","anchor","ancient","anger","angle","animal","ankle","announce","annual",
    "another","answer","anyone","apart","apology","appear","apple","apply","april","arch",
    "area","argue","arise","arm","army","around","arrange","arrest","arrive","arrow",
    "art","article","artist","asleep","aspect","assist","assume","athlete","attack","attend",
    "august","author","auto","autumn","average","avoid","awake","award","aware","away",
    "awesome","awful","baby","bachelor","back","backup","backyard","bacon","badge","bag",
    "balance","bald","ball","banana","band","bank","bar","barely","bargain","barrel",
    "basic","basket","bath","battle","beach","bean","bear","beard","beast","beauty",
    "because","become","beef","before","begin","behave","behind","believe","bell","belong",
    "below","belt","bench","benefit","best","betray","better","between","beyond","bicycle",
    "bid","bike","bill","bird","birth","biscuit","bitter","black","blade","blame",
    "blank","blast","blend","bless","blind","block","blood","bloom","blouse","blue",
    "board","boat","body","boil","bold","bolt","bomb","bond","bonus","book",
    "boost","border","born","boss","both","bother","bottle","bottom","bounce","box",
    "boy","brain","brand","brave","bread","break","breeze","brick","bridge","brief",
    "bright","bring","broad","broken","brother","brown","brush","bubble","budget","build",
    "bulb","bulk","bullet","bundle","bunker","burden","burger","burn","burst","bus",
    "business","busy","butter","button","buyer","buzz","cabin","cable","cactus","cage",
    "cake","call","calm","camera","camp","can","canal","cancel","candy","canoe",
    "canvas","canyon","capable","capital","captain","car","carbon","card","care","cargo",
    "carpet","carry","cart","case","cash","casino","castle","casual","cat","catch",
    "category","cattle","cause","caution","cave","ceiling","celebrity","cell","cement","census",
    "center","central","century","ceramic","certain","chair","chalk","champion","change","chaos",
    "chapter","charge","chase","chat","cheap","check","cheese","chef","cherry","chess",
    "chest","chew","chicken","chief","child","chimney","choice","choose","chorus","chuckle",
    "chunk","church","cigar","cinema","circle","city","civil","claim","clap","clarify",
    "claw","clean","clear","clerk","clever","click","client","cliff","climate","climb",
    "clinic","clip","clock","clog","close","cloth","cloud","clown","club","clue"
]  # ~300 words (~8.2 bits/word). Use BIP39 (2048 words) for ~11 bits/word.


def _load_wordlist(path: str = None) -> list[str]:
    """
    Load a wordlist. Prefers a local BIP39 English file ('bip39_english.txt').
    Falls back to a small built-in list if not found.

    Args:
        path: Optional path to a wordlist file (one word per line).

    Returns:
        list[str]: Wordlist.
    """
    candidates = []
    if path:
        candidates.append(path)
    # Default: next to this file.
    here = os.path.dirname(os.path.abspath(__file__))
    candidates.append(os.path.join(here, "bip39_english.txt"))

    for p in candidates:
        try:
            with open(p, "r", encoding="utf-8") as f:
                words = [w.strip() for w in f.readlines() if w.strip()]
            # Basic sanity: BIP39 is exactly 2048 words.
            if len(words) >= 2048:
                return words
        except Exception:
            pass

    return _FALLBACK_WORDLIST


def generate_master_recovery_phrase(num_words: int = 6, wordlist_path: str | None = None) -> str:
    """
    Generate a human-friendly recovery phrase like: 'guitar apple ocean ...' (6 words).

    Security notes:
      - With a 2048-word list (BIP39), each word ≈ 11 bits. Six words ≈ 66 bits.
      - That’s strong for a recovery secret when combined with your PBKDF2 settings.
      - If the fallback list is used (~300 words), entropy is ≈ 6 * log2(300) ≈ 49 bits.
        This is acceptable for convenience, but add the full BIP39 list in production.

    Args:
        num_words: Number of words to produce (default 6).
        wordlist_path: Optional path to a wordlist file.

    Returns:
        str: Space-separated lowercase words.
    """
    words = _load_wordlist(wordlist_path)
    n = len(words)
    chosen = [words[secrets.randbelow(n)] for _ in range(num_words)]
    return " ".join(chosen)


def normalize_recovery_phrase(phrase: str) -> str:
    """
    Normalize a phrase typed by the user (collapse spaces, lowercase).

    Args:
        phrase: The phrase as typed/pasted by the user.

    Returns:
        str: Normalized phrase suitable for key derivation.
    """
    parts = [p.strip().lower() for p in phrase.strip().split()]
    parts = [p for p in parts if p]  # remove empties
    return " ".join(parts)


def encrypt_dek_with_recovery_phrase(dek: bytes, phrase: str, salt_b64: str) -> str:
    """
    Encrypt a DEK using a human-friendly recovery phrase (6 words).

    Args:
        dek: Data encryption key (Fernet base64).
        phrase: Space-separated words (e.g., from generate_master_recovery_phrase()).
        salt_b64: User's encryption salt (base64).

    Returns:
        str: Encrypted DEK suitable for storage (encrypted_dek_recovery).
    """
    phrase_norm = normalize_recovery_phrase(phrase)
    key = derive_key_from_password(phrase_norm, salt_b64)
    f = Fernet(key)
    return f.encrypt(dek).decode()


def decrypt_dek_with_recovery_phrase(encrypted_dek_recovery: str, phrase: str, salt_b64: str) -> bytes:
    """
    Decrypt a DEK using the human-friendly recovery phrase.

    Args:
        encrypted_dek_recovery: Stored encrypted DEK (string).
        phrase: Space-separated words entered by the user.
        salt_b64: User's encryption salt (base64).

    Returns:
        bytes: The decrypted DEK.

    Raises:
        cryptography.fernet.InvalidToken: If phrase is wrong or data corrupted.
    """
    phrase_norm = normalize_recovery_phrase(phrase)
    key = derive_key_from_password(phrase_norm, salt_b64)
    f = Fernet(key)
    return f.decrypt(encrypted_dek_recovery.encode())


# ============================================================================
# Zero-Knowledge Encryption (Password-Based)
# ============================================================================

def generate_encryption_salt() -> str:
    """
    Generate a unique salt for password-based key derivation.

    Returns:
        str: Base64-encoded salt (safe for database storage)

    Example:
        >>> salt = generate_encryption_salt()
        >>> salt
        'rH8F2vP...'  # 32-byte salt, base64-encoded
    """
    salt = secrets.token_bytes(32)  # 256 bits
    return base64.b64encode(salt).decode()


def derive_key_from_password(password: str, salt_b64: str) -> bytes:
    """
    Derive a Fernet encryption key from a password and salt using PBKDF2.

    Args:
        password: User's password (plain text)
        salt_b64: Base64-encoded salt (from database)

    Returns:
        bytes: Derived Fernet-compatible encryption key

    Notes:
        - Uses PBKDF2-HMAC-SHA256 with 600,000 iterations (OWASP recommendation 2023)
        - Same password + salt always produces same key (deterministic)
        - Different salts produce different keys even with same password

    Example:
        >>> salt = generate_encryption_salt()
        >>> key = derive_key_from_password("mypassword123", salt)
        >>> len(key)
        44  # Fernet keys are 32 bytes + base64 encoding
    """
    salt = base64.b64decode(salt_b64.encode())

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,  # Fernet requires 32-byte keys
        salt=salt,
        iterations=600000,  # OWASP 2023 recommendation
    )

    key_bytes = kdf.derive(password.encode())
    return base64.urlsafe_b64encode(key_bytes)


# ============================================================================
# Envelope Encryption (for loan data)
# ============================================================================

def generate_dek() -> bytes:
    """
    Generate a Data Encryption Key (DEK) for envelope encryption.

    This key is used to encrypt individual loan records. The DEK itself is then:
    - Encrypted with the lender's password (for lender access)
    - Embedded in the borrower access token (for borrower access)

    Returns:
        bytes: A 32-byte Fernet-compatible encryption key

    Example:
        >>> dek = generate_dek()
        >>> len(dek)
        44  # 32 bytes base64-encoded
    """
    return Fernet.generate_key()


def create_token_from_dek(dek: bytes) -> str:
    """
    Create a borrower access token from a DEK.

    The token is simply the DEK encoded as a URL-safe string. This allows
    borrowers to decrypt their loan data using just the unguessable URL.

    Args:
        dek: The data encryption key (32 bytes)

    Returns:
        str: URL-safe token containing the DEK

    Example:
        >>> dek = generate_dek()
        >>> token = create_token_from_dek(dek)
        >>> len(token)
        44  # Similar to old token length
    """
    return dek.decode('utf-8')  # DEK is already base64-urlsafe encoded


def extract_dek_from_token(token: str) -> bytes:
    """
    Extract the DEK from a borrower access token.

    Args:
        token: The borrower access token from the URL

    Returns:
        bytes: The data encryption key

    Raises:
        ValueError: If token is invalid

    Example:
        >>> dek = generate_dek()
        >>> token = create_token_from_dek(dek)
        >>> extracted_dek = extract_dek_from_token(token)
        >>> extracted_dek == dek
        True
    """
    try:
        return token.encode('utf-8')
    except Exception as e:
        raise ValueError(f"Invalid borrower access token: {e}")


def hash_borrower_token(token: str) -> str:
    """The fingerprint stored in loans.borrower_token_hash.

    The token is the loan's DEK, so only this one-way hash goes in the
    database: enough to find the loan when a link is opened, useless for
    decrypting it.
    """
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def server_fernet() -> Fernet:
    """Fernet keyed by the server's ENCRYPTION_KEY.

    Falls back to a key derived from the Flask SECRET_KEY when ENCRYPTION_KEY
    isn't set (local dev, tests), so callers always get a usable key.
    """
    key = os.getenv("ENCRYPTION_KEY")
    if key:
        return Fernet(key.encode())
    from flask import current_app
    secret = (current_app.secret_key or "").encode()
    return Fernet(base64.urlsafe_b64encode(hashlib.sha256(b"lendifyme-server:" + secret).digest()))


def wrap_dek_for_server(dek: bytes) -> str:
    """Wrap a DEK with the server key (loans.dek_server_wrapped)."""
    return server_fernet().encrypt(dek).decode()


def unwrap_dek_for_server(blob: str) -> bytes:
    return server_fernet().decrypt(blob.encode())


def encrypt_dek_with_password(dek: bytes, password: str, salt_b64: str) -> str:
    """
    Encrypt a DEK with the user's password for lender access.

    This allows the lender to decrypt their loan data using their password,
    while the borrower can decrypt using just the token.

    Args:
        dek: The data encryption key to encrypt
        password: User's password
        salt_b64: User's encryption salt from database

    Returns:
        str: Encrypted DEK safe for database storage

    Example:
        >>> dek = generate_dek()
        >>> salt = generate_encryption_salt()
        >>> encrypted = encrypt_dek_with_password(dek, "mypass", salt)
    """
    user_key = derive_key_from_password(password, salt_b64)
    f = Fernet(user_key)
    return f.encrypt(dek).decode()


def decrypt_dek_with_password(encrypted_dek: str, password: str, salt_b64: str) -> bytes:
    """
    Decrypt a DEK using the user's password.

    Args:
        encrypted_dek: The encrypted DEK from database
        password: User's password
        salt_b64: User's encryption salt from database

    Returns:
        bytes: The decrypted data encryption key

    Raises:
        cryptography.fernet.InvalidToken: If password is wrong

    Example:
        >>> dek = generate_dek()
        >>> salt = generate_encryption_salt()
        >>> encrypted = encrypt_dek_with_password(dek, "mypass", salt)
        >>> decrypted = decrypt_dek_with_password(encrypted, "mypass", salt)
        >>> decrypted == dek
        True
    """
    user_key = derive_key_from_password(password, salt_b64)
    f = Fernet(user_key)
    return f.decrypt(encrypted_dek.encode())


def encrypt_field(value: str, dek: bytes) -> str:
    """
    Encrypt a single field value using a DEK.

    Args:
        value: The plaintext value to encrypt (will be converted to string)
        dek: The data encryption key

    Returns:
        str: Encrypted value safe for database storage

    Example:
        >>> dek = generate_dek()
        >>> encrypted = encrypt_field("Alice", dek)
        >>> encrypted
        'gAAAAABh...'
    """
    if value is None:
        return None
    f = Fernet(dek)
    return f.encrypt(str(value).encode()).decode()


def decrypt_field(encrypted_value: str, dek: bytes) -> str:
    """
    Decrypt a single field value using a DEK.

    Args:
        encrypted_value: The encrypted value from database
        dek: The data encryption key

    Returns:
        str: The decrypted plaintext value

    Raises:
        cryptography.fernet.InvalidToken: If decryption fails

    Example:
        >>> dek = generate_dek()
        >>> encrypted = encrypt_field("Alice", dek)
        >>> decrypted = decrypt_field(encrypted, dek)
        >>> decrypted
        'Alice'
    """
    if encrypted_value is None:
        return None
    f = Fernet(dek)
    return f.decrypt(encrypted_value.encode()).decode()


# ============================================================================
# Master Recovery Key (for password recovery without data loss)
# ============================================================================

def generate_master_recovery_key() -> str:
    """
    Generate a strong master recovery key for password recovery.

    The master recovery key is a 32-character alphanumeric key that's shown
    to the user ONCE during registration. It allows password reset without
    data loss by providing an alternative way to decrypt DEKs.

    Returns:
        str: A 32-character recovery key (e.g., "a3f7d9e2b8c1...")

    Example:
        >>> key = generate_master_recovery_key()
        >>> len(key)
        32
    """
    # Generate 32 random bytes and convert to hex (64 chars), then take first 32
    # This gives us a strong 128-bit key that's easy to type
    return secrets.token_hex(16)  # 16 bytes = 32 hex characters


def encrypt_dek_with_recovery_key(dek: bytes, recovery_key: str, salt_b64: str) -> str:
    """
    Encrypt a DEK with the master recovery key.

    This creates a second encrypted copy of the DEK that can be used to
    reset the user's password without losing access to their data.

    Args:
        dek: The data encryption key to encrypt
        recovery_key: The master recovery key (32-character hex string)
        salt_b64: User's encryption salt from database

    Returns:
        str: Encrypted DEK safe for database storage in encrypted_dek_recovery

    Example:
        >>> dek = generate_dek()
        >>> recovery_key = generate_master_recovery_key()
        >>> salt = generate_encryption_salt()
        >>> encrypted = encrypt_dek_with_recovery_key(dek, recovery_key, salt)
    """
    # Derive a key from the recovery key using the same KDF as passwords
    # This ensures consistent encryption strength
    recovery_encryption_key = derive_key_from_password(recovery_key, salt_b64)
    f = Fernet(recovery_encryption_key)
    return f.encrypt(dek).decode()


def decrypt_dek_with_recovery_key(encrypted_dek_recovery: str, recovery_key: str, salt_b64: str) -> bytes:
    """
    Decrypt a DEK using the master recovery key.

    Used during password reset to decrypt all DEKs and re-encrypt them
    with the new password.

    Args:
        encrypted_dek_recovery: The encrypted DEK from loans.encrypted_dek_recovery
        recovery_key: The master recovery key (provided by user)
        salt_b64: User's encryption salt from database

    Returns:
        bytes: The decrypted data encryption key

    Raises:
        cryptography.fernet.InvalidToken: If recovery key is wrong

    Example:
        >>> dek = generate_dek()
        >>> recovery_key = generate_master_recovery_key()
        >>> salt = generate_encryption_salt()
        >>> encrypted = encrypt_dek_with_recovery_key(dek, recovery_key, salt)
        >>> decrypted = decrypt_dek_with_recovery_key(encrypted, recovery_key, salt)
        >>> decrypted == dek
        True
    """
    # Derive key from recovery key using same KDF
    recovery_encryption_key = derive_key_from_password(recovery_key, salt_b64)
    f = Fernet(recovery_encryption_key)
    return f.decrypt(encrypted_dek_recovery.encode())
