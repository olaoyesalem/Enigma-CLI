// crypto-cli.mjs
import crypto from 'crypto';
import inquirer from 'inquirer';



const symmetricAlgorithm = 'aes-256-gcm';
const keyLength = 32;

function deriveKey(password, salt) {
  // scrypt is slow on purpose to resist brute-force attacks.
  return crypto.scryptSync(password, salt, keyLength);
}

function encryptSymmetric(text, password, salt) {
  const key = deriveKey(password, salt);
  const iv = crypto.randomBytes(16); // Always use a new, random IV
  const cipher = crypto.createCipheriv(symmetricAlgorithm, key, iv);
  
  let encrypted = cipher.update(text, 'utf8', 'hex');
  encrypted += cipher.final('hex');
  const authTag = cipher.getAuthTag();
  
  // Return all parts needed for decryption
  return `${iv.toString('hex')}:${authTag.toString('hex')}:${encrypted}`;
}

function decryptSymmetric(encryptedData, password, salt) {
  const key = deriveKey(password, salt);
  const parts = encryptedData.split(':');
  
  if (parts.length !== 3) {
    throw new Error('Invalid encrypted data format. Expected iv:authTag:ciphertext');
  }

  const iv = Buffer.from(parts[0], 'hex');
  const authTag = Buffer.from(parts[1], 'hex');
  const encryptedText = parts[2];

  const decipher = crypto.createDecipheriv(symmetricAlgorithm, key, iv);
  decipher.setAuthTag(authTag); // Verifies the data wasn't tampered with

  let decrypted = decipher.update(encryptedText, 'hex', 'utf8');
  decrypted += decipher.final('utf8');
  return decrypted;
}



function generateKeysCLI() {
  console.log('\nGenerating 2048-bit RSA key pair...');
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
  
  console.log('\n✅ SUCCESS! Here are your keys:');
  console.log('\n--- PUBLIC KEY (Share this) ---');
  console.log(publicKey);
  console.log('--- PRIVATE KEY (Keep this secret!) ---');
  console.log(privateKey);
}

function encryptAsymmetric(data, publicKeyPem) {
  const dataBuffer = Buffer.from(data);
  return crypto.publicEncrypt(
    {
      key: publicKeyPem,
      padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
      oaepHash: 'sha256',
    },
    dataBuffer
  ).toString('hex'); // Return as hex for easier copy/paste
}

function decryptAsymmetric(encryptedDataHex, privateKeyPem) {
  const encryptedBuffer = Buffer.from(encryptedDataHex, 'hex');
  const decryptedBuffer = crypto.privateDecrypt(
    {
      key: privateKeyPem,
      padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
      oaepHash: 'sha256',
    },
    encryptedBuffer
  );
  return decryptedBuffer.toString('utf8');
}




async function handleSymmetric() {
  while (true) {
    const { action } = await inquirer.prompt([
      {
        type: 'list',
        name: 'action',
        message: 'Symmetric Encryption (AES-GCM)',
        choices: [
          'Encrypt',
          'Decrypt',
          new inquirer.Separator(),
          'Back to main menu',
        ],
      },
    ]);

    if (action === 'Encrypt') {
      await askToEncryptSymmetric();
    } else if (action === 'Decrypt') {
      await askToDecryptSymmetric();
    } else if (action === 'Back to main menu') {
      break; // Exit this loop, go back to start()
    }
  }
}

async function askToEncryptSymmetric() {
  console.log('\n--- Symmetric Encrypt ---');
  const answers = await inquirer.prompt([
    {
      type: 'input',
      name: 'message',
      message: 'What is the secret message?',
    },
    {
      type: 'password',
      name: 'password',
      message: 'Enter a password:',
      mask: '*',
    },
    {
      type: 'input',
      name: 'salt',
      message: 'Enter a "salt" (a unique string):',
    },
  ]);

  if (!answers.message || !answers.password || !answers.salt) {
    console.warn('\n⚠️ All fields are required. Encryption cancelled.\n');
    return;
  }
  
  try {
    const encryptedPackage = encryptSymmetric(answers.message, answers.password, answers.salt);
    console.log('\n✅ SUCCESS! (Remember your password AND your salt!)');
    console.log('Here is your encrypted package (copy the whole thing!):');
    console.log(`\n${encryptedPackage}\n`);
  } catch (error) {
    console.error('\n❌ Encryption failed:', error.message);
  }
}

async function askToDecryptSymmetric() {
  console.log('\n--- Symmetric Decrypt ---');
  const answers = await inquirer.prompt([
    {
      type: 'input',
      name: 'encryptedPackage',
      message: 'Paste the full encrypted package (iv:tag:data):',
    },
    {
      type: 'password',
      name: 'password',
      message: 'Enter the password:',
      mask: '*',
    },
    {
      type: 'input',
      name: 'salt',
      message: 'Enter the salt:',
    },
  ]);

  try {
    const decryptedMessage = decryptSymmetric(answers.encryptedPackage, answers.password, answers.salt);
    console.log('\n✅ SUCCESS!');
    console.log('Your decrypted message is:');
    console.log(`\n${decryptedMessage}\n`);
  } catch (error) {
    console.error('\n❌ Decryption Failed! Check your password, salt, or the encrypted data.');
  }
}

async function handleAsymmetric() {
  while (true) {
    const { action } = await inquirer.prompt([
      {
        type: 'list',
        name: 'action',
        message: 'Asymmetric Encryption (RSA)',
        choices: [
          'Generate new key pair',
          'Encrypt with public key',
          'Decrypt with private key',
          new inquirer.Separator(),
          'Back to main menu',
        ],
      },
    ]);

    if (action === 'Generate new key pair') {
      generateKeysCLI();
    } else if (action === 'Encrypt with public key') {
      await askToEncryptAsymmetric();
    } else if (action === 'Decrypt with private key') {
      await askToDecryptAsymmetric();
    } else if (action === 'Back to main menu') {
      break; // Exit this loop, go back to start()
    }
  }
}

async function askToEncryptAsymmetric() {
  console.log('\n--- Asymmetric Encrypt ---');
  const answers = await inquirer.prompt([
    {
      type: 'input',
      name: 'message',
      message: 'What is the message to encrypt?',
    },
    {
      type: 'editor', // 'editor' allows for multi-line paste
      name: 'publicKey',
      message: 'Paste the PUBLIC key (starts with -----BEGIN PUBLIC KEY-----):',
    },
  ]);

  try {
    const encrypted = encryptAsymmetric(answers.message, answers.publicKey);
    console.log('\n✅ SUCCESS!');
    console.log('Here is your encrypted data (hex):');
    console.log(`\n${encrypted}\n`);
  } catch (error) {
    console.error('\n❌ Encryption Failed! Is your public key valid?', error.message);
  }
}

async function askToDecryptAsymmetric() {
  console.log('\n--- Asymmetric Decrypt ---');
  const answers = await inquirer.prompt([
    {
      type: 'input',
      name: 'encryptedHex',
      message: 'Paste the encrypted data (hex):',
    },
    {
      type: 'editor',
      name: 'privateKey',
      message: 'Paste the PRIVATE key (starts with -----BEGIN PRIVATE KEY-----):',
      // Note: 'editor' type unfortunately can't be masked like 'password'
    },
  ]);

  try {
    const decrypted = decryptAsymmetric(answers.encryptedHex, answers.privateKey);
    console.log('\n✅ SUCCESS!');
    console.log('Your decrypted message is:');
    console.log(`\n${decrypted}\n`);
  } catch (error) {
    console.error('\n❌ Decryption Failed! Is your private key correct?', error.message);
  }
}




async function start() {
  console.log('======================================');
  console.log('       Welcome to Engima-CLI 🔒');
  console.log('   Credit: https://github.com/olaoyesalem');
  console.log('======================================');

  while (true) {
    const { type } = await inquirer.prompt([
      {
        type: 'list',
        name: 'type',
        message: 'Which encryption type do you want to use?',
        choices: [
          'Symmetric (Password-based)',
          'Asymmetric (Public/Private Key)',
          new inquirer.Separator(),
          'Exit',
        ],
      },
    ]);

    if (type === 'Symmetric (Password-based)') {
      await handleSymmetric();
    } else if (type === 'Asymmetric (Public/Private Key)') {
      await handleAsymmetric();
    } else if (type === 'Exit') {
      console.log('\nGoodbye!');
      break;
    }
  }
}

// Start the application
start();