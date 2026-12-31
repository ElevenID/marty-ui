import NativeLifecycleConsole from './NativeLifecycleConsole';
import OrgDefaultsSection from './OrgDefaultsSection';

export default function OrganizationSettingsPage() {
  return (
    <NativeLifecycleConsole resource="organization" title="Organization settings">
      {() => <OrgDefaultsSection />}
    </NativeLifecycleConsole>
  );
}
