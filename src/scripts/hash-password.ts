import readline from 'node:readline/promises';
import { stdin as input, stdout as output } from 'node:process';
import { hashPassword } from '../auth.js';

async function main(): Promise<void> {
  const argPassword = process.argv[2];
  let password = argPassword;

  if (!password) {
    const rl = readline.createInterface({ input, output });
    password = await rl.question('Enter admin password to hash: ');
    rl.close();
  }

  if (!password || password.length < 8) {
    console.error('Error: Password must be at least 8 characters.');
    process.exit(1);
  }

  const hash = hashPassword(password);
  console.log('\nAdd this to your .env file:');
  console.log(`ADMIN_PASSWORD_HASH=${hash}`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
