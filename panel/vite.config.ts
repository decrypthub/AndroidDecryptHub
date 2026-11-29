import { defineConfig } from 'vite';
import vue from '@vitejs/plugin-vue';
import { viteSingleFile } from 'vite-plugin-singlefile';
import { cpSync, mkdirSync, renameSync, rmSync } from 'node:fs';
import { dirname, resolve } from 'node:path';

export default defineConfig({
  plugins: [
    vue(),
    viteSingleFile(),
    {
      name: 'emit-index',
      writeBundle() {
        const destination = resolve('../daemon/public/index.html');
        const temporary = `${destination}.${process.pid}.tmp`;
        mkdirSync(dirname(destination), { recursive: true });
        try {
          cpSync('dist/index.html', temporary);
          renameSync(temporary, destination);
        } finally {
          rmSync(temporary, { force: true });
        }
      },
    },
  ],
  build: { outDir: 'dist' },
});
