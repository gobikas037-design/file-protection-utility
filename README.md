import base64
import getpass
import os
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


def derive_key(password: str, salt: bytes) -> bytes:
    """Derive a cryptographic key from a password and salt."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=480_000,
    )
    return base64.urlsafe_b64encode(kdf.derive(password.encode("utf-8")))


def protect_file(file_path: str, password: str) -> None:
    """Encrypt a file's contents and save it with a .enc extension."""
    if not os.path.isfile(file_path):
        print(f"Error: File '{file_path}' not found.")
        return

    with open(file_path, "rb") as file:
        original_data = file.read()

    salt = os.urandom(16)
    key = derive_key(password, salt)
    fernet = Fernet(key)
    encrypted_data = fernet.encrypt(original_data)

    protected_path = f"{file_path}.enc"
    with open(protected_path, "wb") as protected_file:
        # Prepend the 16-byte salt so it can be retrieved during restoration
        protected_file.write(salt + encrypted_data)

    print(f"Success: Protected file saved as '{protected_path}'.")


def restore_file(protected_path: str, password: str) -> None:
    """Decrypt a .enc file and restore its original contents."""
    if not os.path.isfile(protected_path):
        print(f"Error: File '{protected_path}' not found.")
        return

    with open(protected_path, "rb") as protected_file:
        file_content = protected_file.read()

    if len(file_content) < 17:
        print("Error: File format is invalid or corrupted.")
        return

    salt = file_content[:16]
    encrypted_data = file_content[16:]
    key = derive_key(password, salt)
    fernet = Fernet(key)

    try:
        restored_data = fernet.decrypt(encrypted_data)
    except InvalidToken:
        print("Access Denied: Incorrect password or corrupted file.")
        return

    if protected_path.endswith(".enc"):
        output_path = protected_path[:-4]
    else:
        output_path = f"restored_{os.path.basename(protected_path)}"

    with open(output_path, "wb") as restored_file:
        restored_file.write(restored_data)

    print(f"Success: File restored to '{output_path}'.")


def main() -> None:
    print("=== File Protection Utility ===")
    print("1. Protect (Encrypt) a file")
    print("2. Restore (Decrypt) a file")
    choice = input("Select an option (1 or 2): ").strip()

    if choice not in {"1", "2"}:
        print("Invalid selection. Exiting.")
        return

    file_path = input("Enter the file path: ").strip().strip('"').strip("'")
    password = getpass.getpass("Enter password: ")

    if not password:
        print("Error: Password cannot be empty.")
        return

    if choice == "1":
        confirm = getpass.getpass("Confirm password: ")
        if password != confirm:
            print("Error: Passwords do not match.")
            return
        protect_file(file_path, password)
    else:
        restore_file(file_path, password)


if __name__ == "__main__":
    main()
