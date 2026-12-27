import { afterEach, vi } from 'vitest';
import { cleanup } from '@testing-library/react';

// The WebGL background is irrelevant for behaviour tests and jsdom has no WebGL.
vi.mock('../components/ParticleTopology.jsx', () => ({ default: () => null }));

// Demo-specific tests opt in explicitly; application defaults to the real API.
vi.stubEnv('VITE_USE_MOCK', 'true');

// Mock localStorage to avoid jsdom warnings
const localStorageMock = {
  getItem: vi.fn(),
  setItem: vi.fn(),
  removeItem: vi.fn(),
  clear: vi.fn(),
};
Object.defineProperty(window, 'localStorage', { value: localStorageMock, writable: true });

if (!window.matchMedia) {
  window.matchMedia = () => ({ matches: false, addEventListener() {}, removeEventListener() {}, addListener() {}, removeListener() {} });
}

afterEach(() => cleanup());
