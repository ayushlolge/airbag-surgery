import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    include: ['demo-checkout/tests/**/*.test.ts'],
  },
});
