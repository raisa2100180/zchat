import { requireOptionalNativeModule } from 'expo-modules-core';

export interface GuardStatus {
  adminActive: boolean;
  deviceOwner: boolean;
  uninstallBlocked: boolean;
}

interface NativeGuard {
  status(): GuardStatus;
  requestAdmin(): void;
  setUninstallBlocked(blocked: boolean): boolean;
  authorizeRelease(): boolean;
}

const native = requireOptionalNativeModule<NativeGuard>('UninstallGuard');

export const uninstallGuardAvailable = native != null;

export function guardStatus(): GuardStatus {
  return native?.status() ?? { adminActive: false, deviceOwner: false, uninstallBlocked: false };
}

export function enableGuard(): void {
  if (!native) return;
  if (guardStatus().deviceOwner) native.setUninstallBlocked(true);
  else native.requestAdmin();
}

/** Call ONLY after vault.verifyUninstallPassword() returned true. */
export function releaseForUninstall(): void {
  native?.authorizeRelease();
}
