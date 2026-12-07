// Galata on the system Chrome (no browser download); CI sets CHROME_CHANNEL=
// to use Playwright's own Chromium instead.
const baseConfig = require('@jupyterlab/galata/lib/playwright-config');

const channel = process.env.CHROME_CHANNEL ?? 'chrome';

module.exports = {
  ...baseConfig,
  use: {
    ...baseConfig.use,
    ...(channel ? { channel } : {}),
    video: process.env.CI ? 'retain-on-failure' : 'off' // video needs Playwright's ffmpeg
  },
  webServer: {
    command: 'jlpm start',
    url: 'http://localhost:8888/lab',
    timeout: 120 * 1000,
    reuseExistingServer: !process.env.CI
  }
};
