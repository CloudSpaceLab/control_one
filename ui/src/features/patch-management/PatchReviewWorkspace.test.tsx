import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { expect, it, vi } from 'vitest';
import { PatchReviewWorkspace } from './PatchReviewWorkspace';

vi.mock('./PatchOrganizationPanel', () => ({
  PatchOrganizationPanel: () => <label>Unsaved organization draft<input defaultValue="" /></label>,
}));
vi.mock('./TenantRolePanel', () => ({
  TenantRolePanel: () => <p>Existing tenant permission evidence</p>,
}));
vi.mock('./PatchReviewPanel', () => ({
  PatchReviewPanel: () => <p>Saved priority rules</p>,
}));
vi.mock('./PatchOperationsPanel', () => ({
  PatchOperationsPanel: () => <p>Saved operational controls</p>,
}));

it('preserves an unsaved draft while switching sections and exposes only the selected panel', async () => {
  const user = userEvent.setup();
  render(<PatchReviewWorkspace tenantId="lab" />);
  await user.type(screen.getByRole('textbox', { name: 'Unsaved organization draft' }), 'Reviewed canary scope');
  await user.click(screen.getByRole('tab', { name: /Access & permissions/ }));
  expect(screen.getByText('Existing tenant permission evidence')).toBeVisible();
  expect(screen.queryByRole('textbox', { name: 'Unsaved organization draft' })).not.toBeInTheDocument();
  expect(screen.getAllByRole('tabpanel')).toHaveLength(1);
  await user.click(screen.getByRole('tab', { name: /Organization approval/ }));
  expect(screen.getByRole('textbox', { name: 'Unsaved organization draft' })).toHaveValue('Reviewed canary scope');
});

it('supports keyboard navigation between policy sections', async () => {
  const user = userEvent.setup();
  render(<PatchReviewWorkspace tenantId="lab" />);
  await user.click(screen.getByRole('tab', { name: /Organization approval/ }));
  await user.keyboard('{ArrowDown}');
  expect(screen.getByRole('tab', { name: /Access & permissions/ })).toHaveAttribute('aria-selected', 'true');
  expect(screen.getByText('Existing tenant permission evidence')).toBeVisible();
});
