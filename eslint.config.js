const js = require('@eslint/js');
const globals = require('globals');

module.exports = [
  {
    ignores: ['public/**', 'frontend/**', 'node_modules/**', 'data/**', 'coverage/**']
  },
  js.configs.recommended,
  {
    languageOptions: {
      ecmaVersion: 2022,
      sourceType: 'commonjs',
      globals: {
        // Globali Node.js completi (incluse __dirname, setImmediate, TextDecoder,
        // TextEncoder, Buffer, process, URL, AbortController, fetch).
        ...globals.node
      }
    },
    rules: {
      'no-unused-vars': ['error', { args: 'none', caughtErrors: 'none' }],
      eqeqeq: ['error', 'smart'],
      'no-throw-literal': 'error'
    }
  }
];
