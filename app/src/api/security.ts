import { api } from './client';

export type LoginEntry = {
  id: number;
  user_id: number;
  timestamp: string;
  ip: string;
  device: string;
  location: string;
  status: 'normal' | 'suspicious';
  safe: boolean;
};

export async function listLogins(): Promise<LoginEntry[]> {
  return api<LoginEntry[]>('/security/logins');
}

export async function markLoginSafe(id: number): Promise<{ message: string }> {
  return api(`/security/logins/${id}/safe`, { method: 'POST' });
}
