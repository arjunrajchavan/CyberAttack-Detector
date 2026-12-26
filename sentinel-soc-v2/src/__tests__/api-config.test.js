import { afterEach, describe, expect, it, vi } from 'vitest';

afterEach(() => {
  vi.unstubAllEnvs();
  vi.resetModules();
});

describe('API configuration', () => {
  it('uses the real API when mock mode is not explicitly enabled', async () => {
    vi.stubEnv('VITE_USE_MOCK', '');
    vi.stubEnv('VITE_REAL_ENDPOINTS', '');
    vi.resetModules();

    const { getApiConfiguration } = await import('../api/client.js');
    const config = getApiConfiguration();

    expect(config.mockByDefault).toBe(false);
    expect(config.mockEndpoints).toEqual([]);
  });
});
