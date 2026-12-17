
use aes_gcm::{
    Aes256Gcm,
    aead::{Aead, KeyInit},
};
use base16ct::mixed;
use pbkdf2::pbkdf2_hmac;
use sha2::Sha256;
use std::fs;

const PBKDF2_ROUNDS: u32 = 600_000;
const KEY_SIZE: usize = 32;

// Convert hexadecimal strings into bytes.
fn decode_hex(hex: &str) -> Result<Vec<u8>, String> {
    mixed::decode_vec(hex).map_err(|e| format!("Invalid hex: {e}"))
}

// Derive a 32-byte password key using PBKDF2.
fn derive_password_key(password: &str, salt: &[u8]) -> [u8; KEY_SIZE] {
    let mut password_key = [0u8; KEY_SIZE];

    pbkdf2_hmac::<Sha256>(
        password.as_bytes(),
        salt,
        PBKDF2_ROUNDS,
        &mut password_key,
    );

    password_key
}

// Decrypt data using AES-256-GCM.
fn decrypt_aes(
    key: &[u8],
    nonce: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, String> {
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| format!("Invalid AES key: {e}"))?;

    // Convert nonce into the required 12-byte array.
    let nonce_array: [u8; 12] = nonce
        .try_into()
        .map_err(|_| "Invalid nonce length".to_string())?;

    cipher
        .decrypt((&nonce_array).into(), ciphertext)
        .map_err(|_| "AES-GCM authentication failed".to_string())
}

// Decrypt a complete password vault.
fn decrypt_vault(
    vault_line: &str,
    password: &str,
) -> Result<(String, Vec<u8>), String> {
    let fields: Vec<&str> = vault_line.trim().split(':').collect();

    if fields.len() != 6 {
        return Err("Invalid vault format".to_string());
    }

    let username = fields[0].to_string();

    // Decode the hexadecimal fields.
    let salt = decode_hex(fields[1])?;
    let key_nonce = decode_hex(fields[2])?;
    let wrapped_key = decode_hex(fields[3])?;
    let vault_nonce = decode_hex(fields[4])?;
    let encrypted_vault = decode_hex(fields[5])?;

    // Check the expected lengths.
    if salt.len() != 16 {
        return Err("Invalid salt length".to_string());
    }

    if key_nonce.len() != 12 || vault_nonce.len() != 12 {
        return Err("Invalid nonce length".to_string());
    }

    if wrapped_key.len() != 48 {
        return Err("Invalid wrapped key length".to_string());
    }

    // Step 1: Derive the password key.
    let password_key = derive_password_key(password, &salt);

    // Step 2: Decrypt the wrapped vault key.
    let vault_key = decrypt_aes(
        &password_key,
        &key_nonce,
        &wrapped_key,
    )?;

    // Step 3: Decrypt the actual vault.
    let vault_contents = decrypt_aes(
        &vault_key,
        &vault_nonce,
        &encrypted_vault,
    )?;

    Ok((username, vault_contents))
}

// Read nonempty lines from a file.
fn read_lines(path: &str) -> Result<Vec<String>, String> {
    let contents = fs::read_to_string(path)
        .map_err(|e| format!("Could not read {path}: {e}"))?;

    Ok(contents
        .lines()
        .map(|line| line.trim().to_string())
        .filter(|line| !line.is_empty())
        .collect())
}

fn main() -> Result<(), String> {
    // =====================================
    // PART 1: PRACTICE VAULT
    // =====================================

    println!("Practice vault:");

    let practice_vaults = read_lines("practice/vaults")?;
    let practice_passwords = read_lines("practice/passwords")?;

    if practice_vaults.is_empty() || practice_passwords.is_empty() {
        return Err("Practice files are empty".to_string());
    }

    let practice_password = &practice_passwords[0];

    match decrypt_vault(&practice_vaults[0], practice_password) {
        Ok((username, contents)) => {
            println!("Username: {}", username);
            println!("Password: {}", practice_password);
            println!(
                "Vault contents:\n{}",
                String::from_utf8_lossy(&contents)
            );
        }

        Err(e) => {
            println!("Practice vault decryption failed: {}", e);
        }
    }

    // =====================================
    // PART 2: BREACH VAULTS
    // =====================================

    println!("\nBreach vaults:");

    let breach_vaults = read_lines("breach/vaults")?;
    let breach_passwords = read_lines("breach/passwords")?;

    let mut cracked_count = 0;

    // Try each breached password against each vault.
    for vault in &breach_vaults {
        let username = vault.split(':').next().unwrap_or("unknown");

        println!("\nTrying vault: {}", username);

        let mut cracked = false;

        for password in &breach_passwords {
            match decrypt_vault(vault, password) {
                Ok((username, contents)) => {
                    println!("\nSUCCESS!");
                    println!("Username: {}", username);
                    println!("Password: {}", password);
                    println!(
                        "Vault contents:\n{}",
                        String::from_utf8_lossy(&contents)
                    );

                    cracked_count += 1;
                    cracked = true;

                    // Stop trying passwords for this vault.
                    break;
                }

                Err(_) => {
                    // Incorrect password; try the next one.
                }
            }
        }

        if !cracked {
            println!("No matching password found.");
        }
    }

    // =====================================
    // RESULTS
    // =====================================

    println!("\n=================================");
    println!("Cracking complete!");

    println!(
        "Successfully cracked {} of {} vaults.",
        cracked_count,
        breach_vaults.len()
    );

    Ok(())
}

