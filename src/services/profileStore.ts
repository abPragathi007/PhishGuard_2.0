import type { User } from "@supabase/supabase-js";
import { supabase, supabaseConfigured } from "./supabase";

export const PROFILE_STORAGE_KEY = "phishguard_user_profile";
export const PROFILE_UPDATED_EVENT = "phishguard-profile-updated";

export interface UserProfile {
  displayName: string;
  email: string;
  role: string;
  organization: string;
  department: string;
  location: string;
  bio: string;
  alertThreshold: number;
  autoDefangCopy: boolean;
  updatedAt: string;
}

export const DEFAULT_PROFILE: UserProfile = {
  displayName: "Security Analyst",
  email: "",
  role: "Threat Triage Analyst",
  organization: "PhishGuard Workspace",
  department: "Security Operations",
  location: "",
  bio: "Inspecting suspicious links, email redirects, and lookalike domains safely offline.",
  alertThreshold: 70,
  autoDefangCopy: true,
  updatedAt: "",
};

export function getInitials(name: string): string {
  const parts = name
    .trim()
    .split(/\s+/)
    .filter(Boolean);
  if (parts.length === 0) return "PG";
  if (parts.length === 1) return parts[0].slice(0, 2).toUpperCase();
  return `${parts[0][0]}${parts[parts.length - 1][0]}`.toUpperCase();
}

export function readLocalProfile(): UserProfile {
  const raw = localStorage.getItem(PROFILE_STORAGE_KEY);
  if (!raw) return { ...DEFAULT_PROFILE };
  try {
    const parsed = JSON.parse(raw) as Partial<UserProfile>;
    return {
      ...DEFAULT_PROFILE,
      ...parsed,
      alertThreshold:
        typeof parsed.alertThreshold === "number" &&
        parsed.alertThreshold >= 40 &&
        parsed.alertThreshold <= 95
          ? parsed.alertThreshold
          : DEFAULT_PROFILE.alertThreshold,
      autoDefangCopy:
        typeof parsed.autoDefangCopy === "boolean"
          ? parsed.autoDefangCopy
          : DEFAULT_PROFILE.autoDefangCopy,
    };
  } catch {
    return { ...DEFAULT_PROFILE };
  }
}

export function saveLocalProfile(patch: Partial<UserProfile>): UserProfile {
  const current = readLocalProfile();
  const next: UserProfile = {
    ...current,
    ...patch,
    updatedAt: new Date().toISOString(),
  };
  localStorage.setItem(PROFILE_STORAGE_KEY, JSON.stringify(next));
  window.dispatchEvent(new CustomEvent(PROFILE_UPDATED_EVENT));
  return next;
}

export function resetLocalProfile(): UserProfile {
  const next: UserProfile = {
    ...DEFAULT_PROFILE,
    updatedAt: new Date().toISOString(),
  };
  localStorage.setItem(PROFILE_STORAGE_KEY, JSON.stringify(next));
  window.dispatchEvent(new CustomEvent(PROFILE_UPDATED_EVENT));
  return next;
}

export async function loadProfileState(): Promise<{
  profile: UserProfile;
  user: User | null;
}> {
  const local = readLocalProfile();
  if (!supabaseConfigured || !supabase) {
    return { profile: local, user: null };
  }

  try {
    const { data } = await supabase.auth.getSession();
    const user = data.session?.user ?? null;
    if (!user) {
      return { profile: local, user: null };
    }

    const metaProfile = (user.user_metadata?.phishguard_profile ??
      {}) as Partial<UserProfile>;
    const merged: UserProfile = {
      ...local,
      ...metaProfile,
      displayName:
        local.updatedAt && local.displayName !== DEFAULT_PROFILE.displayName
          ? local.displayName
          : metaProfile.displayName || local.displayName,
      email: user.email || local.email || metaProfile.email || "",
    };

    localStorage.setItem(PROFILE_STORAGE_KEY, JSON.stringify(merged));
    window.dispatchEvent(new CustomEvent(PROFILE_UPDATED_EVENT));
    return { profile: merged, user };
  } catch {
    return { profile: local, user: null };
  }
}

export async function persistProfile(
  profile: UserProfile
): Promise<{ profile: UserProfile; syncedCloud: boolean; cloudError?: string }> {
  const saved = saveLocalProfile(profile);

  if (!supabaseConfigured || !supabase) {
    return { profile: saved, syncedCloud: false };
  }

  try {
    const { data } = await supabase.auth.getSession();
    if (!data.session) {
      return { profile: saved, syncedCloud: false };
    }
    const { error } = await supabase.auth.updateUser({
      data: {
        phishguard_profile: saved,
        display_name: saved.displayName,
      },
    });
    if (error) {
      return { profile: saved, syncedCloud: false, cloudError: error.message };
    }
    return { profile: saved, syncedCloud: true };
  } catch {
    return { profile: saved, syncedCloud: false };
  }
}
