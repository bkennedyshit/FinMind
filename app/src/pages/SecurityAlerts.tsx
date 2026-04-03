import { useEffect, useState } from 'react';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { listLogins, markLoginSafe, type LoginEntry } from '@/api/security';
import { useToast } from '@/components/ui/use-toast';

export function SecurityAlerts() {
  const [logins, setLogins] = useState<LoginEntry[]>([]);
  const [loading, setLoading] = useState(true);
  const { toast } = useToast();

  const fetchLogins = async () => {
    try {
      setLoading(true);
      setLogins(await listLogins());
    } catch {
      toast({ title: 'Error', description: 'Failed to load login history', variant: 'destructive' });
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => { void fetchLogins(); }, []);

  const handleMarkSafe = async (id: number) => {
    try {
      await markLoginSafe(id);
      setLogins((prev) => prev.map((l) => (l.id === id ? { ...l, safe: true } : l)));
      toast({ title: 'Marked safe', description: 'Login has been reviewed.' });
    } catch {
      toast({ title: 'Error', description: 'Failed to mark login as safe', variant: 'destructive' });
    }
  };

  const now = new Date();
  const weekAgo = new Date(now.getTime() - 7 * 24 * 60 * 60 * 1000);
  const alertsThisWeek = logins.filter(
    (l) => l.status === 'suspicious' && !l.safe && new Date(l.timestamp) >= weekAgo,
  ).length;
  const lastLogin = logins.length ? new Date(logins[0].timestamp).toLocaleString() : '—';

  return (
    <div className="container-financial py-8 space-y-6">
      <h1 className="text-2xl font-bold">Security Alerts</h1>

      <div className="grid gap-4 sm:grid-cols-2">
        <Card>
          <CardHeader className="pb-2"><CardTitle className="text-sm font-medium text-muted-foreground">Last Login</CardTitle></CardHeader>
          <CardContent><p className="text-lg font-semibold">{lastLogin}</p></CardContent>
        </Card>
        <Card>
          <CardHeader className="pb-2"><CardTitle className="text-sm font-medium text-muted-foreground">Alerts This Week</CardTitle></CardHeader>
          <CardContent><p className="text-lg font-semibold">{alertsThisWeek}</p></CardContent>
        </Card>
      </div>

      {loading ? (
        <p className="text-muted-foreground">Loading…</p>
      ) : (
        <Card>
          <CardContent className="p-0">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Timestamp</TableHead>
                  <TableHead>IP</TableHead>
                  <TableHead>Device</TableHead>
                  <TableHead>Location</TableHead>
                  <TableHead>Status</TableHead>
                  <TableHead>Action</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {logins.map((l) => (
                  <TableRow key={l.id}>
                    <TableCell>{new Date(l.timestamp).toLocaleString()}</TableCell>
                    <TableCell className="font-mono text-xs">{l.ip}</TableCell>
                    <TableCell>{l.device}</TableCell>
                    <TableCell>{l.location}</TableCell>
                    <TableCell>
                      {l.safe ? (
                        <Badge variant="secondary">Reviewed</Badge>
                      ) : l.status === 'suspicious' ? (
                        <Badge variant="destructive">Suspicious</Badge>
                      ) : (
                        <Badge variant="default">Normal</Badge>
                      )}
                    </TableCell>
                    <TableCell>
                      {l.status === 'suspicious' && !l.safe && (
                        <Button size="sm" variant="outline" onClick={() => void handleMarkSafe(l.id)}>
                          Mark as safe
                        </Button>
                      )}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
      )}
    </div>
  );
}
