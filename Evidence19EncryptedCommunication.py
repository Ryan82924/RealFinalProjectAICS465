use std::io::{self, Read, Write};
use std::net::TcpStream;

use rand::{thread_rng, RngCore};

use rsa::{
    pkcs8::DecodePublicKey,
    pkcs1v15::{Signature, VerifyingKey},
    signature::Verifier,
    Pkcs1v15Encrypt,
    RsaPublicKey,
};

use sha2::Sha256;

use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm,
    Nonce,
};

mod messages;
use messages::{EncryptedMessage, HelloMessage, ServerResponse};

fn main() -> Result<(), Box<dyn std::error::Error>> {

    // Connect to the server.
    let mut stream = match TcpStream::connect("127.0.0.1:2222") {
        Ok(stream) => stream,
        Err(_) => {
            println!("Could not connect to server. Check that it is running");
            return Ok(());
        }
    };

    println!("Connected to server");

    // Generate a random 32-byte nonce.
    let mut nonce = [0u8; 32];
    thread_rng().fill_bytes(&mut nonce);

    // Create and send the initial Hello Message.
    let hello = HelloMessage {
        signed_message: vec![],
        pub_key: "".to_string(),
        nonce,
    };

    let json = hello.to_json()?;
    stream.write_all(json.as_bytes())?;

    // Receive the server's Hello Message.
    let mut buffer = [0u8; 4096];
    let bytes_read = stream.read(&mut buffer)?;

    if bytes_read == 0 {
        return Err("Server disconnected".into());
    }

    let server_json =
        std::str::from_utf8(&buffer[..bytes_read])?;

    let server_hello =
        HelloMessage::from_json(server_json.to_string())?;

    // Check whether the server returned our original nonce.
    println!("Nonce matches: {}", server_hello.nonce == nonce);
    println!("Signature length: {}", server_hello.signed_message.len());

    // Import the server's RSA public key.
    let public_key =
        RsaPublicKey::from_public_key_pem(&server_hello.pub_key)?;

    // Create a verifying key using RSA PKCS#1 v1.5.
    let verifying_key =
        VerifyingKey::<Sha256>::new(public_key.clone());

    // Convert the received signature into a Signature struct.
    let signature =
        Signature::try_from(server_hello.signed_message.as_slice())?;

    // Verify the signature using our original nonce.
    verifying_key.verify(&nonce, &signature)
        .map_err(|_| "Server signature verification failed")?;

    println!("Hello exchanged");

    // Continue communicating with the server.
    loop {

        // Read input from the terminal.
        let mut input = String::new();

        print!("Enter message: ");
        io::stdout().flush()?;

        io::stdin().read_line(&mut input)?;

        let message = input.trim();

        // Exit if the user enters "exit".
        if message == "exit" {
            break;
        }

        // Generate a new 32-byte AES key.
        let mut key = [0u8; 32];
        thread_rng().fill_bytes(&mut key);

        // Generate a new 12-byte AES nonce.
        let mut nonce_bytes = [0u8; 12];
        thread_rng().fill_bytes(&mut nonce_bytes);

        // Create the AES-256-GCM cipher.
        let cipher = Aes256Gcm::new_from_slice(&key)?;

        // Encrypt the user's message.
        let ciphertext = cipher.encrypt(
            Nonce::from_slice(&nonce_bytes),
            message.as_bytes(),
        ).map_err(|_| "AES encryption failed")?;

        // Encrypt the AES key using the server's RSA public key.
        let encrypted_key = public_key.encrypt(
            &mut thread_rng(),
            Pkcs1v15Encrypt,
            &key,
        )?;

        // Construct the Encrypted Message.
        let encrypted = EncryptedMessage {
            encrypted_key,
            nonce_bytes: nonce_bytes.to_vec(),
            ciphertext,
        };

        // Convert the message to JSON and send it.
        let json = encrypted.to_json()?;
        stream.write_all(json.as_bytes())?;

        // Receive the server's response.
        let mut buffer = [0u8; 4096];
        let bytes_read = stream.read(&mut buffer)?;

        if bytes_read == 0 {
            return Err("Server disconnected".into());
        }

        let response_json =
            std::str::from_utf8(&buffer[..bytes_read])?;

        let response =
            ServerResponse::from_json(response_json.to_string())?;

        // Make sure the server provided a valid AES-GCM nonce.
        if response.nonce_bytes.len() != 12 {
            return Err("Invalid server nonce length".into());
        }

        // Decrypt the server's response using the same AES key.
        let plaintext = cipher.decrypt(
            Nonce::from_slice(&response.nonce_bytes),
            response.encrypted_message.as_ref(),
        ).map_err(|_| "AES decryption failed")?;

        // Convert the decrypted bytes into text.
        let received = String::from_utf8(plaintext)?;

        println!("Received: {}", received);
    }

    Ok(())
}
