/**
 * Formatting utilities for dates, certificates and other display values.
 */

/** Format an ISO date string for display. */
export function formatDate(iso: string | undefined | null): string {
  if (!iso) return '-';
  try {
    return new Date(iso).toLocaleDateString(undefined, {
      year: 'numeric',
      month: 'short',
      day: 'numeric',
    });
  } catch {
    return iso;
  }
}

/** Format an ISO date string with time. */
export function formatDateTime(iso: string | undefined | null): string {
  if (!iso) return '-';
  try {
    return new Date(iso).toLocaleString(undefined, {
      year: 'numeric',
      month: 'short',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
    });
  } catch {
    return iso;
  }
}

/** Calculate days remaining until a date. */
export function daysRemaining(iso: string | undefined | null): number | null {
  if (!iso) return null;
  const date = new Date(iso);
  const now = new Date();
  return Math.ceil((date.getTime() - now.getTime()) / (1000 * 60 * 60 * 24));
}

/** Truncate a serial number for display. */
export function formatSerial(serial: string | undefined | null): string {
  if (!serial) return '-';
  if (serial.length <= 16) return serial;
  return `${serial.slice(0, 8)}...${serial.slice(-8)}`;
}

/** Format a certificate subject for display. */
export function formatSubject(subject: string | undefined | null): string {
  if (!subject) return '-';
  // Extract CN from DN string like "CN=example.com,O=Org,..."
  const cnMatch = subject.match(/CN=([^,]+)/i);
  return cnMatch ? cnMatch[1] : subject;
}

/** Format a number with thousands separators. */
export function formatNumber(n: number | undefined | null): string {
  if (n === undefined || n === null) return '-';
  return n.toLocaleString();
}
