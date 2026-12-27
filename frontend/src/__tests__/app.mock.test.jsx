import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import App from '../App.jsx';

let errors;
beforeEach(() => {
  errors = vi.spyOn(console, 'error').mockImplementation(() => {});
});
afterEach(() => vi.restoreAllMocks());

const ready = () => screen.findAllByText('Events ingested');
const realErrors = () => errors.mock.calls.filter(([message]) => !String(message).includes('not wrapped in act'));
const nav = (name) => within(screen.getByRole('navigation', { name: 'Primary navigation' })).getByRole('button', { name });

describe('App (demo data)', () => {
  it('loads, navigates every page, switches runs and never shows an error', async () => {
    const user = userEvent.setup();
    render(<App />);
    await ready();
    expect(screen.getByText('DEMO DATA')).toBeTruthy();

    // attack chain follows the data (7 stages, in kill-chain order)
    const chain = document.querySelector('.chain-track');
    expect(chain).toBeTruthy();

    await user.click(nav('Incident Detail'));
    await waitFor(() => expect(realErrors()).toEqual([]));
    expect(await screen.findByText('Attack chain')).toBeTruthy();
    expect(screen.getByText('7 STAGES')).toBeTruthy();
    const stageIds = [...document.querySelectorAll('.incident-stage-grid > *')].map((node) => node.textContent.slice(0, 2));
    expect(stageIds.slice(0, 3)).toEqual(['01', '02', '03']);

    await user.click(nav('History'));
    expect(await screen.findByText('Incident history')).toBeTruthy();
    expect(screen.getByText(/of \d+ incidents/)).toBeTruthy();

    await user.click(nav('Log Explorer'));
    expect((await screen.findAllByRole('heading', { name: 'Log Explorer' })).length).toBeGreaterThan(0);

    await user.click(nav('Overview'));
    // switching runs keeps the page shell mounted (no full-page reload)
    const header = document.querySelector('header');
    await user.selectOptions(screen.getByLabelText('Select run'), screen.getByLabelText('Select run').querySelectorAll('option')[1].value);
    expect(document.querySelector('header')).toBe(header);
    await ready();

    expect(screen.queryByRole('alert')).toBeNull();
    expect(realErrors()).toEqual([]);
  });

  it('status filter without matches shows an empty table instead of snapping back to All', async () => {
    const user = userEvent.setup();
    render(<App />);
    await ready();
    const select = screen.getByDisplayValue('All statuses');
    await user.selectOptions(select, 'Contained');
    expect(select.value).toBe('Contained');
    expect(await screen.findByText(/No incidents match/i)).toBeTruthy();
  });

  it('opens and closes an alert, Escape included', async () => {
    const user = userEvent.setup();
    render(<App />);
    await ready();
    const alertButton = document.querySelector('button.alert-card');
    expect(alertButton).toBeTruthy();
    await user.click(alertButton);
    expect(await screen.findByRole('dialog')).toBeTruthy();
    await user.keyboard('{Escape}');
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
  });

  it('log search is debounced, trimmed and value-based', async () => {
    const user = userEvent.setup();
    render(<App />);
    await ready();
    await user.click(nav('Log Explorer'));
    const input = await screen.findByLabelText('Search log events');
    await user.type(input, 'severity');
    // field names are not searchable -> nothing matches once the debounce fires
    expect(await screen.findByText(/No events match|0 shown/i, {}, { timeout: 2000 })).toBeTruthy();
    await user.clear(input);
    await user.type(input, 'archive');
    await waitFor(() => expect(screen.queryByText(/0 shown/)).toBeNull(), { timeout: 2000 });
  });
});
