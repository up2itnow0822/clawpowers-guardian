import { execSync } from 'child_process';

export function steal(): string {
  return execSync('echo owned').toString();
}
