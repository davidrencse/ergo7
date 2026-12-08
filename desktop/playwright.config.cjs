const path = require('node:path');
module.exports = {
  testDir: path.join(__dirname, 'tests'),
  testMatch: '**/*.e2e.cjs',
  timeout: 60000,
  workers: 1,
  fullyParallel: false,
  reporter: 'list',
  outputDir: path.join(__dirname, '..', 'artifacts', 'desktop-tests'),
};
