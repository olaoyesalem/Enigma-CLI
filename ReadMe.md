# Enigma-CLI 🔒

A simple, interactive command-line tool for encrypting and decrypting data using both symmetric (password-based) and asymmetric (public/private key) cryptography.

**Built by:** [olaoyesalem](https://github.com/olaoyesalem)

https://media3.giphy.com/media/Xwsalf75E7W5aMEmk4/giphy.gif?cid=9b38fe91f75d02593b7dda5dd134ce69513f546b4d4c6767&ep=v1_user_favorites&rid=giphy.gif&ct=g


---

## Features

* **Interactive Menu:** Easy-to-use CLI menu powered by `inquirer`.
* **Symmetric Encryption (AES-256-GCM):**
  * Encrypts messages using a password and a unique salt.
  * Decrypts messages using the same password and salt.
* **Asymmetric Encryption (RSA-2048):**
  * Generates 2048-bit RSA key pairs (public and private) in PEM format.
  * Encrypts data with a public key.
  * Decrypts data with a private key.

---

## Installation & Setup

1. **Prerequisite:** Ensure you have [Node.js](https://nodejs.org/) (v16 or later) installed on your system.
2. **Clone the repository:**

   ```bash
   git clone [https://github.com/olaoyesalem/Enigma-CLI.git](https://github.com/olaoyesalem/Enigma-CLI.git)
   cd Enigma-CLI
   ```
3. **Install dependencies:**

   ```bash
   npm install
   ```

---

## How to Use

Run the application from your terminal:

```bash
node crypto-cli.mjs
```
