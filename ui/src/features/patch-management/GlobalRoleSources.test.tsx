import {act, render, screen, waitFor} from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import {beforeEach, expect, it, vi} from 'vitest';
import {GlobalRoleSources} from './GlobalRoleSources';
const api=vi.hoisted(()=>({getGlobalRoleSources:vi.fn(),reviewGlobalRoleSource:vi.fn(),changeAdministratorRoleSource:vi.fn(),migrateAuthenticationIdentity:vi.fn()}));
vi.mock('../../hooks/useApiClient',()=>({useApiClient:()=>api}));
const fixture={revision:'reviewed-snapshot',effective_roles:['viewer'],grants:[{assignment_id:'assignment',role:'viewer',source:'legacy_unknown',expires_at:null}]};
it.each([false,true])('shows LDAP unattended execution blocked with immutable binding=%s',async(binding)=>{
 api.getGlobalRoleSources.mockResolvedValue({...fixture,grants:[{...fixture.grants[0],source:'directory'}],execution_authority:{directory_backed:true,authentication_backed:false,configured:false,binding_present:binding,detail:'LDAP-backed unattended patch execution is blocked. Successful sign-in does not authorize these actions.'}});
 render(<GlobalRoleSources userID="ldap-user" onReviewed={vi.fn()}/>);
 expect(await screen.findByText('Unattended patch authority')).toBeVisible();
 expect(screen.getByText('Execution blocked')).toBeVisible();
 expect(screen.getByText('Directory identity binding')).toBeVisible();
 expect(screen.getByText(binding?'Retained':'Not retained')).toBeVisible();
 expect(screen.getByText('Not qualified')).toBeVisible();
 expect(screen.queryByRole('link',{name:"Review this identity's provider decisions"})).not.toBeInTheDocument();
 expect(screen.queryByText('Fresh authorization required')).not.toBeInTheDocument();
});
beforeEach(()=>{vi.resetAllMocks();api.getGlobalRoleSources.mockResolvedValue(fixture);});
it('requires a reason and submits the exact reviewed assignment and snapshot',async()=>{
 const user=userEvent.setup();const changed=vi.fn();api.reviewGlobalRoleSource.mockResolvedValue({...fixture,revision:'next',grants:[{...fixture.grants[0],source:'administrator'}]});
 render(<GlobalRoleSources userID="existing-user" onReviewed={changed}/>);
 const action=await screen.findByRole('button',{name:'Record administrator ownership of viewer'});expect(action).toBeDisabled();
 await user.type(screen.getByLabelText('Role source review reason'),'Reviewed existing change authorization');await user.click(action);
 await waitFor(()=>expect(api.reviewGlobalRoleSource).toHaveBeenCalledWith('existing-user',{assignment_id:'assignment',expected_revision:'reviewed-snapshot',reason:'Reviewed existing change authorization'}));
 await waitFor(()=>expect(changed).toHaveBeenCalledOnce());expect(screen.queryByRole('button',{name:'Record administrator ownership of viewer'})).not.toBeInTheDocument();
});
it('removes the reviewed draft after a conflict until refreshed',async()=>{
 const user=userEvent.setup();api.reviewGlobalRoleSource.mockRejectedValue(new Error('Role evidence changed'));
 render(<GlobalRoleSources userID="existing-user" onReviewed={vi.fn()}/>);
 await screen.findByRole('button',{name:'Record administrator ownership of viewer'});await user.type(screen.getByLabelText('Role source review reason'),'Reviewed existing change authorization');
 await user.click(screen.getByRole('button',{name:'Record administrator ownership of viewer'}));expect(await screen.findByRole('alert')).toHaveTextContent('Role evidence changed');expect(screen.queryByRole('button',{name:'Record administrator ownership of viewer'})).not.toBeInTheDocument();
});

it('requires a reviewed administrator-only change and preserves the returned directory grant',async()=>{
 const user=userEvent.setup();const changed=vi.fn();
 api.getGlobalRoleSources.mockResolvedValue({...fixture,administrator_changes_available:true,grants:[{...fixture.grants[0],source:'administrator'},{...fixture.grants[0],source:'directory'}]});
 api.changeAdministratorRoleSource.mockResolvedValue({...fixture,revision:'next',grants:[{...fixture.grants[0],source:'directory'}]});
 render(<GlobalRoleSources userID="existing-user" onReviewed={changed}/>);
 await screen.findByRole('button',{name:'Review revoke viewer'});
 await user.type(screen.getByLabelText('Role source review reason'),'Remove only the administrator viewer grant');
 await user.click(screen.getByRole('button',{name:'Review revoke viewer'}));
 expect(api.changeAdministratorRoleSource).not.toHaveBeenCalled();
 expect(screen.getByRole('group',{name:'Review administrator grant change'})).toHaveTextContent('Revoke administrator grant: viewer');
 await user.click(screen.getByRole('button',{name:'Apply reviewed administrator grant change'}));
 await waitFor(()=>expect(api.changeAdministratorRoleSource).toHaveBeenCalledWith('existing-user',expect.objectContaining({assignment_id:'assignment',expected_revision:'reviewed-snapshot',action:'revoke',reason:'Remove only the administrator viewer grant'})));
 await waitFor(()=>expect(changed).toHaveBeenCalledOnce());
 expect(screen.queryByRole('button',{name:'Review revoke viewer'})).not.toBeInTheDocument();
 expect(screen.getByRole('region',{name:'Global role sources'})).toHaveTextContent('directory');
});

it('validates text-entry deadlines and binds the exact UTC time to the reviewed change',async()=>{
 const user=userEvent.setup();
 api.getGlobalRoleSources.mockResolvedValue({...fixture,administrator_changes_available:true,grants:[{...fixture.grants[0],source:'administrator'}]});
 api.changeAdministratorRoleSource.mockResolvedValue({...fixture,grants:[]});
 render(<GlobalRoleSources userID="existing-user" onReviewed={vi.fn()}/>);
 await screen.findByRole('button',{name:'Enter deadline as text'});await user.click(screen.getByRole('button',{name:'Enter deadline as text'}));
 await user.type(screen.getByLabelText('Role source review reason'),'Bounded administrator deadline review');
 await user.type(screen.getByLabelText('Administrator grant expiry'),'invalid');await user.click(screen.getByRole('button',{name:'Review expiry for viewer'}));
 expect(await screen.findByRole('alert')).toHaveTextContent('future local deadline');expect(api.changeAdministratorRoleSource).not.toHaveBeenCalled();
 await user.clear(screen.getByLabelText('Administrator grant expiry'));await user.type(screen.getByLabelText('Administrator grant expiry'),'2099-01-02T10:30');
 await user.click(screen.getByRole('button',{name:'Review expiry for viewer'}));expect(api.changeAdministratorRoleSource).not.toHaveBeenCalled();
 await user.click(screen.getByRole('button',{name:'Apply reviewed administrator grant change'}));
 await waitFor(()=>expect(api.changeAdministratorRoleSource).toHaveBeenCalledWith('existing-user',expect.objectContaining({action:'set_expiry',expires_at:new Date('2099-01-02T10:30').toISOString(),expected_revision:'reviewed-snapshot'})));
});

it('labels expired source grants while showing the server-authorized effective roles',async()=>{
 api.getGlobalRoleSources.mockResolvedValue({...fixture,effective_roles:[],grants:[{...fixture.grants[0],source:'administrator',expires_at:'2020-01-01T00:00:00Z'}]});
 render(<GlobalRoleSources userID="existing-user" onReviewed={vi.fn()}/>);
 expect(await screen.findByText('Expired')).toBeVisible();
 expect(screen.getByText('None')).toBeVisible();
 expect(api.reviewGlobalRoleSource).not.toHaveBeenCalled();expect(api.changeAdministratorRoleSource).not.toHaveBeenCalled();
});

it('reloads effective authority when the displayed grant reaches its deadline',async()=>{
 vi.useFakeTimers();
 try {
  const deadline=new Date(Date.now()+1000).toISOString();
  const grants=[{...fixture.grants[0],source:'administrator',expires_at:deadline}];
  api.getGlobalRoleSources.mockResolvedValueOnce({...fixture,grants}).mockResolvedValue({...fixture,grants,effective_roles:[]});
  render(<GlobalRoleSources userID="existing-user" onReviewed={vi.fn()}/>);
  await act(async()=>{});
  expect(api.getGlobalRoleSources).toHaveBeenCalledTimes(1);
  await act(async()=>{await vi.advanceTimersByTimeAsync(1100);});
  expect(api.getGlobalRoleSources).toHaveBeenCalledTimes(2);
  expect(screen.getByText('Expired')).toBeVisible();expect(screen.getByText('None')).toBeVisible();
  expect(api.changeAdministratorRoleSource).not.toHaveBeenCalled();
 } finally {vi.useRealTimers();}
});

it('binds explicit migration confirmation to the reviewed authority, subject and grant preservation',async()=>{
 const user=userEvent.setup();api.getGlobalRoleSources.mockResolvedValue({...fixture,authentication_migration_available:true,authentication_authorities:['static']});
 api.migrateAuthenticationIdentity.mockResolvedValue({...fixture,authentication_migration_available:false});
 render(<GlobalRoleSources userID="existing-user" onReviewed={vi.fn()}/>);
 await screen.findByRole('button',{name:'Review authentication migration'});
 await user.type(screen.getByLabelText('Role source review reason'),'Approved legacy identity binding');
 await user.type(screen.getByLabelText('Migration verified subject'),'legacy-reviewer');
 expect(screen.getByRole('button',{name:'Review authentication migration'})).toBeDisabled();
 await user.click(screen.getByRole('checkbox',{name:/I authorize retaining/}));await user.click(screen.getByRole('button',{name:'Review authentication migration'}));
 await user.clear(screen.getByLabelText('Migration verified subject'));await user.type(screen.getByLabelText('Migration verified subject'),'changed-after-review');
 expect(api.migrateAuthenticationIdentity).not.toHaveBeenCalled();
 await user.click(screen.getByRole('button',{name:'Apply reviewed authentication migration'}));
 await waitFor(()=>expect(api.migrateAuthenticationIdentity).toHaveBeenCalledWith('existing-user',{expected_revision:'reviewed-snapshot',authority:'static',subject:'legacy-reviewer',reason:'Approved legacy identity binding',preserve_as_administrator:true}));
});

it('shows the backend authority block without offering an execution override',async()=>{
 api.getGlobalRoleSources.mockResolvedValue({...fixture,grants:[{...fixture.grants[0],source:'authentication'}],execution_authority:{authentication_backed:true,configured:false,binding_present:true,detail:'The current-provider authority connection is not configured. SSO-backed unattended execution remains blocked.'}});
 render(<GlobalRoleSources userID="sso-user" onReviewed={vi.fn()}/>);
 expect(await screen.findByRole('heading',{name:'Unattended patch authority'})).toBeInTheDocument();
 expect(screen.getByRole('status')).toHaveTextContent('SSO-backed unattended execution remains blocked');
 expect(screen.getByText('Retained',{exact:true})).toBeVisible();
 expect(screen.getByText('Not configured',{exact:true})).toBeVisible();
 expect(screen.getByText('Execution blocked',{exact:true})).toBeVisible();
 expect(screen.queryByLabelText('Role source review reason')).not.toBeInTheDocument();
 expect(screen.getByRole('status')).toHaveTextContent('This status does not authorize a patch');
 expect(screen.queryByRole('button',{name:/enable.*execution/i})).not.toBeInTheDocument();
 const link=screen.getByRole('link',{name:"Review this identity's provider decisions"});
 const destination=new URL(link.getAttribute('href')!, 'http://localhost');
 expect(destination.pathname).toMatch(/\/audit$/);
 expect(destination.searchParams.get('scope')).toBe('global_identity');
 expect(destination.searchParams.get('action')).toBe('identity.execution_authority.check');
 expect(destination.searchParams.get('q')).toBe('sso-user');
 expect(screen.getByText(/A retained allowed snapshot is historical evidence/)).toBeVisible();
});

it('does not present a configured connection as permission to patch',async()=>{
 api.getGlobalRoleSources.mockResolvedValue({...fixture,grants:[],effective_roles:[],execution_authority:{authentication_backed:true,configured:true,binding_present:true,detail:'Each action needs fresh provider and local permission checks.'}});
 render(<GlobalRoleSources userID="sso-user" onReviewed={vi.fn()}/>);
 expect(await screen.findByText('Fresh authorization required',{exact:true})).toBeVisible();
 expect(screen.getByText('None',{exact:true})).toBeVisible();
 expect(screen.queryByLabelText('Role source review reason')).not.toBeInTheDocument();
 expect(screen.queryByRole('button',{name:/enable.*execution/i})).not.toBeInTheDocument();
 expect(api.changeAdministratorRoleSource).not.toHaveBeenCalled();
});

it('withdraws the previous authority and grant snapshot while a refresh is pending',async()=>{
 const user=userEvent.setup();
 let finish!: (value: typeof fixture)=>void;
 api.getGlobalRoleSources.mockResolvedValueOnce({...fixture,execution_authority:{authentication_backed:true,configured:false,binding_present:true,detail:'Unattended execution remains blocked.'}})
  .mockImplementationOnce(()=>new Promise(resolve=>{finish=resolve;}));
 render(<GlobalRoleSources userID="sso-user" onReviewed={vi.fn()}/>);
 await screen.findByRole('heading',{name:'Unattended patch authority'});
 await user.click(screen.getByRole('button',{name:'Refresh role sources'}));
 expect(screen.getByRole('status')).toHaveTextContent('Refreshing role and authority evidence');
 expect(screen.queryByRole('heading',{name:'Unattended patch authority'})).not.toBeInTheDocument();
 expect(screen.queryByText('Effective global roles:')).not.toBeInTheDocument();
 expect(screen.queryByRole('button',{name:'Record administrator ownership of viewer'})).not.toBeInTheDocument();
 expect(screen.getByRole('button',{name:'Refresh role sources'})).toBeDisabled();
 await act(async()=>{finish({...fixture,effective_roles:[],grants:[]});});
 expect(screen.getByText('None')).toBeVisible();
 expect(screen.queryByText(/Refreshing role and authority evidence/)).not.toBeInTheDocument();
 expect(api.reviewGlobalRoleSource).not.toHaveBeenCalled();
});

it('keeps old evidence unavailable after a failed refresh and recovers on a fresh request',async()=>{
 const user=userEvent.setup();
 api.getGlobalRoleSources.mockResolvedValueOnce(fixture).mockRejectedValueOnce(new Error('untrusted raw failure')).mockResolvedValueOnce({...fixture,effective_roles:[],grants:[]});
 render(<GlobalRoleSources userID="existing-user" onReviewed={vi.fn()}/>);
 await screen.findByRole('button',{name:'Record administrator ownership of viewer'});
 await user.click(screen.getByRole('button',{name:'Refresh role sources'}));
 expect(await screen.findByRole('alert')).toHaveTextContent('Role source evidence is unavailable');
 expect(screen.queryByText('Effective global roles:')).not.toBeInTheDocument();
 expect(screen.queryByText('untrusted raw failure')).not.toBeInTheDocument();
 await user.click(screen.getByRole('button',{name:'Refresh role sources'}));
 expect(await screen.findByText('None')).toBeVisible();
 expect(screen.queryByRole('alert')).not.toBeInTheDocument();
 expect(api.changeAdministratorRoleSource).not.toHaveBeenCalled();
});

it.each(['success','failure'])('ignores a superseded identity response with late %s',async(outcome)=>{
 let finish!: (value: typeof fixture)=>void;
 let fail!: (reason: Error)=>void;
 api.getGlobalRoleSources.mockImplementationOnce(()=>new Promise((resolve,reject)=>{finish=resolve;fail=reject;}))
  .mockResolvedValueOnce({...fixture,effective_roles:['operator'],grants:[]});
 const {rerender}=render(<GlobalRoleSources userID="old-user" onReviewed={vi.fn()}/>);
 rerender(<GlobalRoleSources userID="current-user" onReviewed={vi.fn()}/>);
 expect(await screen.findByText('operator')).toBeVisible();
 await act(async()=>{if(outcome==='success')finish(fixture);else fail(new Error('late old-user error'));});
 expect(screen.getByText('operator')).toBeVisible();
 expect(screen.queryByText('viewer')).not.toBeInTheDocument();
 expect(screen.queryByRole('alert')).not.toBeInTheDocument();
 expect(api.reviewGlobalRoleSource).not.toHaveBeenCalled();
 expect(api.getGlobalRoleSources.mock.calls.map(call=>call[0])).toEqual(['old-user','current-user']);
});
