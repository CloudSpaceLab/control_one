import {render,screen,waitFor,fireEvent} from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import {beforeEach,it,expect,vi} from 'vitest';
import {PatchOrganizationPanel} from './PatchOrganizationPanel';

it('shows the saved disruption controls for the independent reviewer', async () => {
  const response = fixture();
  api.getPatchOrganizationPolicy.mockResolvedValue({...response, record: {...response.record, bound_controls: {
    urgency: {rules: []},
    operations: {
      retention: {days: 90, legal_hold: true},
      notifications: {enabled: false},
      automation: {
        mode: 'approved_scheduled', enabled: true, node_ids: ['node-1'], canary_node_ids: ['node-1'],
        packages: ['liblzma5'], exclusions: [], window_id: 'window-1',
        valid_until: '2026-12-28T10:00:00Z', health_profile: 'ubuntu-apt-service-reboot-v1',
        require_reboot_verification: true, require_health: false,
      },
    },
  }}});
  render(<PatchOrganizationPanel tenantId="lab"/>);
  expect(await screen.findByText(/ubuntu-apt-service-reboot-v1/)).toHaveTextContent('2026-12-28T10:00:00Z');
  expect(screen.getByText('Reboot verification').nextElementSibling).toHaveTextContent('Required');
  expect(screen.getByText('Service health').nextElementSibling).toHaveTextContent('Disabled in saved controls');
});
const api=vi.hoisted(()=>({getPatchOrganizationPolicy:vi.fn(),savePatchOrganizationPolicy:vi.fn()}));
vi.mock('@/hooks/useApiClient',()=>({useApiClient:()=>api}));
const fixture=()=>({record:{revision:2,status:'review',policy:{name:'Lab-only',owner_id:'author',approver_id:'approver',responsibilities:'Lab',scope:'No production',customer_authorization:'Fixture',exclusions:'All production',reason:'Test',effective_at:'2026-11-03T09:00:00Z',expires_at:'2026-11-04T09:00:00Z'},urgency_revision:1,operations_revision:7,authored_by:'author',changed_by:'author'},history:[],history_limit:50,administrators:[{id:'author',name:'Author'},{id:'approver',name:'Approver'}],can_manage:true,current_user_id:'author',review_status:'Policy is review.',installation_authorized:false,execution_integration:'Sign-off only; installation remains separate.'});
beforeEach(()=>{vi.resetAllMocks();api.getPatchOrganizationPolicy.mockResolvedValue(fixture());});
it('prevents author self-approval and never implies installation authority',async()=>{render(<PatchOrganizationPanel tenantId="lab"/>);expect(await screen.findByRole('button',{name:'Approve saved organizational policy'})).toBeDisabled();expect(screen.getByText('Sign-off only; installation remains separate.')).toBeVisible();expect(api.savePatchOrganizationPolicy).not.toHaveBeenCalled();});
it('requires confirmation and retains a failed approval for investigation',async()=>{const user=userEvent.setup();api.getPatchOrganizationPolicy.mockResolvedValue({...fixture(),current_user_id:'approver'});api.savePatchOrganizationPolicy.mockRejectedValue(new Error('Saved controls changed'));render(<PatchOrganizationPanel tenantId="lab"/>);await user.click(await screen.findByRole('button',{name:'Approve saved organizational policy'}));expect(api.savePatchOrganizationPolicy).not.toHaveBeenCalled();await user.click(screen.getByRole('button',{name:'Confirm saved policy action'}));expect(await screen.findByRole('alert')).toHaveTextContent('Saved controls changed');expect(api.savePatchOrganizationPolicy).toHaveBeenCalledWith('lab',2,'approve',fixture().record.policy);});
it('ignores late evidence from the previous tenant',async()=>{let finish:(value:unknown)=>void=()=>{};api.getPatchOrganizationPolicy.mockImplementation((tenant:string)=>tenant==='old'?new Promise(resolve=>{finish=resolve;}):Promise.resolve({...fixture(),review_status:'New tenant evidence'}));const view=render(<PatchOrganizationPanel tenantId="old"/>);view.rerender(<PatchOrganizationPanel tenantId="new"/>);expect(await screen.findByText('New tenant evidence')).toBeVisible();finish({...fixture(),review_status:'Old tenant evidence'});await waitFor(()=>expect(screen.queryByText('Old tenant evidence')).not.toBeInTheDocument());});
it('persists native date input as explicit UTC rather than losing the entered dates',async()=>{const user=userEvent.setup();render(<PatchOrganizationPanel tenantId="lab"/>);await user.click(await screen.findByText('Configure organizational policy (administrator)'));fireEvent.input(screen.getByLabelText('Policy effective time (UTC)'),{target:{value:'2026-11-03T10:30'}});fireEvent.input(screen.getByLabelText('Policy expiry (UTC)'),{target:{value:'2026-11-04T10:30'}});await user.click(screen.getByRole('button',{name:'Save organizational draft'}));expect(api.savePatchOrganizationPolicy).toHaveBeenCalledWith('lab',2,'draft',expect.objectContaining({effective_at:'2026-11-03T10:30:00.000Z',expires_at:'2026-11-04T10:30:00.000Z'}));});
it('permits a designated independent CISO to approve without allowing edits',async()=>{api.getPatchOrganizationPolicy.mockResolvedValue({...fixture(),current_user_id:'approver',can_manage:false,can_approve:true});const user=userEvent.setup();render(<PatchOrganizationPanel tenantId="lab"/>);expect(await screen.findByRole('button',{name:'Approve saved organizational policy'})).toBeEnabled();await user.click(screen.getByText('Configure organizational policy (administrator)'));expect(screen.getByRole('button',{name:'Save organizational draft'})).toBeDisabled();expect(screen.getByRole('button',{name:'Submit saved policy for review'})).toBeDisabled();expect(screen.getByRole('button',{name:'Withdraw organizational record'})).toBeDisabled();});
