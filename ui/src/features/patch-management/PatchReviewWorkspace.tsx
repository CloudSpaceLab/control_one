import { useState } from 'react';
import { ClipboardCheck, Settings2, ShieldCheck, Users } from 'lucide-react';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { PatchOrganizationPanel } from './PatchOrganizationPanel';
import { PatchOperationsPanel } from './PatchOperationsPanel';
import { PatchReviewPanel } from './PatchReviewPanel';
import { TenantRolePanel } from './TenantRolePanel';
import './PatchReviewWorkspace.css';

const sections = [
  { value: 'organization', label: 'Organization approval', detail: 'Scope, owners and sign-off', icon: ClipboardCheck },
  { value: 'access', label: 'Access & permissions', detail: 'People and allowed actions', icon: Users },
  { value: 'priorities', label: 'Priorities & ownership', detail: 'Risk rules and finding reviews', icon: ShieldCheck },
  { value: 'operations', label: 'Operational controls', detail: 'Retention, alerts and automation', icon: Settings2 },
];

export function PatchReviewWorkspace({ tenantId }: { tenantId: string }): JSX.Element {
  const [active, setActive] = useState('organization');

  return (
    <div className="patch-review-workspace">
      <header className="patch-review-heading">
        <h2>Review policy & ownership</h2>
        <p>Review the operating scope, responsible people and rules for this tenant.</p>
      </header>
      <Tabs value={active} onValueChange={setActive} orientation="vertical" className="patch-review-layout">
        <TabsList aria-label="Policy sections" className="patch-review-navigation">
          {sections.map(({ value, label, detail, icon: Icon }) => (
            <TabsTrigger key={value} value={value} className="patch-review-section-link">
              <Icon aria-hidden="true" size={18} />
              <span><strong>{label}</strong><small>{detail}</small></span>
            </TabsTrigger>
          ))}
        </TabsList>
        <div className="patch-review-content">
          <TabsContent value="organization" forceMount hidden={active !== 'organization'} className="patch-review-panel">
            <PatchOrganizationPanel tenantId={tenantId} />
          </TabsContent>
          <TabsContent value="access" forceMount hidden={active !== 'access'} className="patch-review-panel">
            <TenantRolePanel tenantId={tenantId} />
          </TabsContent>
          <TabsContent value="priorities" forceMount hidden={active !== 'priorities'} className="patch-review-panel">
            <PatchReviewPanel tenantId={tenantId} />
          </TabsContent>
          <TabsContent value="operations" forceMount hidden={active !== 'operations'} className="patch-review-panel">
            <PatchOperationsPanel tenantId={tenantId} />
          </TabsContent>
        </div>
      </Tabs>
    </div>
  );
}
