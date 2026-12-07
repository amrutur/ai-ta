// Unit tests cover the pure modules (stream parsing, cell to question
// mapping); they import no JupyterLab packages, so plain ts-jest suffices.
module.exports = {
  preset: 'ts-jest',
  testEnvironment: 'node',
  testRegex: 'src/__tests__/.*\\.spec\\.ts$',
  transform: { '^.+\\.ts$': ['ts-jest', { tsconfig: { module: 'commonjs', types: ['jest'] } }] }
};
