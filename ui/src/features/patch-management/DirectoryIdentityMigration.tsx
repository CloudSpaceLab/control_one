import { useEffect, useRef, useState } from 'react';
import { Button } from '../../components/ui/button';
import { useApiClient } from '../../hooks/useApiClient';

export function DirectoryIdentityMigration({userID,onReviewed}:{userID:string;onReviewed:()=>void}) {
  const api=useApiClient();
  const [preview,setPreview]=useState<{email:string;revision:string;identity_key:string;directory_dn:string}|null>(null);
  const [reason,setReason]=useState('');
  const [preserve,setPreserve]=useState(false);
  const [busy,setBusy]=useState(false);
  const [error,setError]=useState('');
  const generation=useRef({value:0});
  useEffect(()=>{const scope=generation.current;scope.value++;setPreview(null);setReason('');setPreserve(false);setBusy(false);setError('');return()=>{scope.value++;};},[userID]);
  const load=async()=>{
    const current=++generation.current.value;setBusy(true);setPreview(null);setPreserve(false);setError('');
    try{const result=await api.previewDirectoryMigration(userID);if(current===generation.current.value)setPreview(result);}
    catch{if(current===generation.current.value)setError('Current directory identity is unavailable. Refresh before reviewing.');}
    finally{if(current===generation.current.value)setBusy(false);}
  };
  const apply=async()=>{
    if(!preview||busy||!preserve||reason.trim().length<10)return;
    const current=++generation.current.value;setBusy(true);setError('');
    try{
      await api.applyDirectoryMigration(userID,{expected_revision:preview.revision,expected_identity_key:preview.identity_key,reason:reason.trim(),preserve_existing_grants:true});
      if(current===generation.current.value){setPreview(null);onReviewed();}
    }catch{if(current===generation.current.value){setPreview(null);setPreserve(false);setError('Migration was not confirmed. Refresh directory and grant evidence before retrying.');}}
    finally{if(current===generation.current.value)setBusy(false);}
  };
  return <section aria-label="Legacy LDAP identity migration" className="rounded-xl border border-border-subtle bg-elevated p-4 space-y-3">
    <h4 className="text-sm font-semibold">Review legacy LDAP account binding</h4>
    <p className="text-xs text-text-secondary">An independent global administrator must verify that the current directory entry is the person who owns this existing account. Email alone is not proof. This preserves known grant owners and deadlines; explicitly retained unknown grants become administrator-owned. Existing sessions are revoked.</p>
    <Button type="button" variant="outline" disabled={busy} onClick={()=>void load()}>Check current directory identity</Button>
    {error&&<p role="alert" className="text-sm text-state-critical">{error}</p>}
    {busy&&<p role="status" className="text-xs text-text-secondary">Checking current evidence…</p>}
    {preview&&<div role="group" aria-label="Reviewed directory identity" className="space-y-3 border-t border-border-subtle pt-3">
      <dl className="text-xs space-y-2"><div><dt className="text-text-secondary">Account email</dt><dd className="break-all">{preview.email}</dd></div><div><dt className="text-text-secondary">Current directory entry</dt><dd className="break-all">{preview.directory_dn}</dd></div><div><dt className="text-text-secondary">Immutable directory key</dt><dd className="break-all font-mono">{preview.identity_key}</dd></div></dl>
      <label className="block text-sm">Migration authorization and reason<textarea aria-label="Directory migration reason" value={reason} onChange={e=>setReason(e.target.value)} maxLength={2000} className="mt-1 block w-full rounded-lg border border-border-subtle bg-surface p-2" /></label>
      <label className="flex gap-2 text-xs"><input type="checkbox" checked={preserve} onChange={e=>setPreserve(e.target.checked)} />I verified this is the same person and authorize retaining existing grants without extending deadlines.</label>
      <Button type="button" disabled={busy||!preserve||reason.trim().length<10} onClick={()=>void apply()}>Apply reviewed LDAP migration</Button>
    </div>}
  </section>;
}
