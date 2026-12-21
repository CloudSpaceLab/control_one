import { act, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, expect, it, vi } from 'vitest';
import { DirectoryIdentityMigration } from './DirectoryIdentityMigration';
const api=vi.hoisted(()=>({previewDirectoryMigration:vi.fn(),applyDirectoryMigration:vi.fn()}));
vi.mock('../../hooks/useApiClient',()=>({useApiClient:()=>api}));
const evidence={email:'employee@example.invalid',revision:'reviewed-revision',identity_key:'verified-immutable-key',directory_dn:'uid=employee,dc=example,dc=invalid'};
beforeEach(()=>{vi.resetAllMocks();api.previewDirectoryMigration.mockResolvedValue(evidence);api.applyDirectoryMigration.mockResolvedValue({migrated:true});});
it('requires current directory evidence, an explicit ownership attestation and a reason before applying the exact reviewed binding',async()=>{
 const user=userEvent.setup(),reviewed=vi.fn();render(<DirectoryIdentityMigration userID="legacy-account" onReviewed={reviewed}/>);
 expect(screen.queryByRole('button',{name:'Apply reviewed LDAP migration'})).not.toBeInTheDocument();
 await user.click(screen.getByRole('button',{name:'Check current directory identity'}));
 const apply=await screen.findByRole('button',{name:'Apply reviewed LDAP migration'});expect(apply).toBeDisabled();
 await user.type(screen.getByLabelText('Directory migration reason'),'Employee identity independently verified');expect(apply).toBeDisabled();
 await user.click(screen.getByRole('checkbox'));await user.click(apply);
 await waitFor(()=>expect(api.applyDirectoryMigration).toHaveBeenCalledWith('legacy-account',{expected_revision:evidence.revision,expected_identity_key:evidence.identity_key,reason:'Employee identity independently verified',preserve_existing_grants:true}));
 await waitFor(()=>expect(reviewed).toHaveBeenCalledOnce());
});
it('withholds migration controls when the directory cannot verify identity',async()=>{
 api.previewDirectoryMigration.mockRejectedValue(new Error('directory outage'));const user=userEvent.setup();render(<DirectoryIdentityMigration userID="legacy-account" onReviewed={vi.fn()}/>);
 await user.click(screen.getByRole('button',{name:'Check current directory identity'}));expect(await screen.findByRole('alert')).toHaveTextContent('unavailable');expect(screen.queryByRole('checkbox')).not.toBeInTheDocument();expect(api.applyDirectoryMigration).not.toHaveBeenCalled();
});
it('discards an earlier account lookup after changing the target account',async()=>{
 let resolve!:(value:typeof evidence)=>void;api.previewDirectoryMigration.mockReturnValue(new Promise(r=>{resolve=r;}));const user=userEvent.setup();const rendered=render(<DirectoryIdentityMigration userID="first" onReviewed={vi.fn()}/>);
 await user.click(screen.getByRole('button',{name:'Check current directory identity'}));rendered.rerender(<DirectoryIdentityMigration userID="second" onReviewed={vi.fn()}/>);
 await act(async()=>resolve(evidence));expect(screen.queryByText(evidence.identity_key)).not.toBeInTheDocument();expect(screen.queryByRole('button',{name:'Apply reviewed LDAP migration'})).not.toBeInTheDocument();
});
it('removes a rejected review and requires fresh directory evidence before retrying',async()=>{
 api.applyDirectoryMigration.mockRejectedValue(new Error('conflict'));const user=userEvent.setup(),reviewed=vi.fn();render(<DirectoryIdentityMigration userID="legacy-account" onReviewed={reviewed}/>);
 await user.click(screen.getByRole('button',{name:'Check current directory identity'}));await screen.findByRole('button',{name:'Apply reviewed LDAP migration'});
 await user.type(screen.getByLabelText('Directory migration reason'),'Employee identity independently verified');await user.click(screen.getByRole('checkbox'));await user.click(screen.getByRole('button',{name:'Apply reviewed LDAP migration'}));
 expect(await screen.findByRole('alert')).toHaveTextContent('Refresh');expect(screen.queryByText(evidence.identity_key)).not.toBeInTheDocument();expect(reviewed).not.toHaveBeenCalled();
 await user.click(screen.getByRole('button',{name:'Check current directory identity'}));expect(await screen.findByRole('checkbox')).not.toBeChecked();expect(screen.getByRole('button',{name:'Apply reviewed LDAP migration'})).toBeDisabled();
});
