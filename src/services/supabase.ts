import { createClient } from "@supabase/supabase-js";

const url = import.meta.env.VITE_SUPABASE_URL;
const anon = import.meta.env.VITE_SUPABASE_ANON_KEY;

export const supabase = url && anon ? createClient(url, anon) : null;
export const supabaseConfigured = supabase !== null;

export interface ScanRecord {
  id?: string;
  user_id?: string;
  url: string;
  normalized_url: string;
  verdict: "legitimate" | "suspicious" | "indeterminate";
  phishing_probability: number;
  model_version: string;
  created_at?: string;
}
