import React, { useState, useEffect, useMemo } from 'react';
import {
  Search,
  Download,
  RefreshCw,
  AlertCircle,
  Users,
  Send,
  ArrowUpDown,
  FileSpreadsheet,
  FileText,
  ShieldCheck,
  XCircle,
  Lock,
  Eye,
  EyeOff,
  History,
  CheckCircle2,
  Clock,
  Trash2,
  UserPlus,
  ExternalLink,
  AtSign,
} from 'lucide-react';

type ActivityStatus =
  | 'ACTIVE_5H'
  | 'ACTIVE_10H'
  | 'ACTIVE_24H'
  | 'ACTIVE_7D'
  | 'ACTIVE_30D'
  | 'INACTIVE_30D_PLUS'
  | 'UNKNOWN';

type FilterWindow =
  | 'all'
  | 'active_5h'
  | 'active_10h'
  | 'active_24h'
  | 'active_7d'
  | 'active_30d'
  | 'inactive_7d'
  | 'inactive_30d'
  | 'with_username'
  | 'no_username'
  | 'unknown';

type SourceCategoryFilter = 'all' | 'directory_and_messages' | 'directory_only' | 'messages_only';

interface MemberRecord {
  user_id: string;
  username: string | null;
  display_name: string;
  group_id: string;
  group_name: string;
  first_observed_message_at: string | null;
  last_observed_message_at: string | null;
  total_messages_observed: number;
  in_participant_directory: boolean;
  source_method: string;
  activity_status: ActivityStatus;
  has_username: boolean;
}

interface ExtractionDiagnosticsSummary {
  request_received_at: string;
  target_username: string;
  password_check_passed: boolean;
  mtproto_credentials_configured: boolean;
  missing_credentials: string[];
  telethon_connected: boolean;
  telethon_authorized: boolean;
  session_status_detail: string;
  username_resolution_succeeded: boolean;
  username_resolution_method: string;
  resolved_group_id: string;
  resolved_group_title: string | null;
  resolved_entity_type: string;
  rpc_exception_class: string | null;
  rpc_safe_error_message: string | null;
  participant_directory_result: {
    attempted: boolean;
    status: string;
    admins_retrieved: number;
    regular_members_retrieved: number;
    total_directory_records: number;
    pages_fetched: number;
    rpc_exception_class: string | null;
    rpc_safe_error_message: string | null;
  };
  message_history_result: {
    attempted: boolean;
    status: string;
    messages_scanned: number;
    unique_authors_observed: number;
    channel_posts_skipped: number;
    service_messages_skipped: number;
    pages_fetched: number;
    rpc_exception_class: string | null;
    rpc_safe_error_message: string | null;
  };
  records_retrieved: {
    directory_records: number;
    message_author_records: number;
    bot_api_admin_records: number;
    total_unique_records: number;
  };
  diagnostic_status: string;
  diagnostic_summary: string;
}

interface CommunityMetadata {
  job_id?: number;
  data_mode?: 'REAL_EXTRACTION' | 'REAL_TELEGRAM_EXTRACTION' | 'SYNTHETIC_TEST_SANDBOX';
  job_status:
    | 'COMPLETED'
    | 'PARTIAL'
    | 'RESTRICTED'
    | 'CONFIG_ERROR'
    | 'UNAUTHORIZED_SESSION'
    | 'USERNAME_NOT_FOUND'
    | 'RATE_LIMITED'
    | 'CONNECTION_ERROR'
    | 'NO_USER_RECORDS'
    | 'CANCELLED'
    | 'FAILED'
    | 'IDLE';
  completeness_classification: string;
  group_id: string;
  group_name: string;
  handle: string;
  source_url: string;
  extracted_at: string;
  extraction_method: string;
  joined_target_group: boolean;
  non_member_verification_status: string;
  reported_member_count: number | string | null;
  extracted_record_count: number;
  directory_status: string;
  participant_directory_status?: string;
  directory_api_restriction: string | null;
  message_history_status?: string;
  history_api_restriction: string | null;
  admins_extracted_count: number;
  regular_members_extracted_count: number;
  directory_participants_retrieved?: number;
  messages_scanned: number;
  unique_posters_observed: number;
  unique_message_authors_observed?: number;
  earliest_message_at: string | null;
  latest_message_at: string | null;
  history_coverage_days: number;
  mtproto_configured?: boolean;
  diagnostic_notice: string;
  extraction_diagnostics?: ExtractionDiagnosticsSummary | null;
}

interface ExtractionHistoryItem {
  job_id: number;
  owner_id: string;
  group_id: string;
  group_name: string;
  handle: string;
  extracted_at: string;
  job_status: string;
  completeness_classification: string;
  messages_scanned: number;
  extracted_record_count: number;
}

interface AuthorizedUserEntry {
  username: string;
  username_lower: string;
  user_id: string | null;
  role: 'owner' | 'operator' | 'viewer';
  granted_by: string;
  granted_at: string;
  verified: boolean;
}

interface BotInlineButton {
  label: string;
  command: string;
  url?: string;
}

interface BotMessage {
  id: string;
  sender: 'user' | 'bot';
  callerLabel?: string;
  text: string;
  timestamp: string;
  inlineButtons?: BotInlineButton[];
}

const FILTER_OPTIONS: { key: FilterWindow; label: string }[] = [
  { key: 'all', label: 'All Members' },
  { key: 'active_5h', label: 'Active ≤ 5h' },
  { key: 'active_10h', label: 'Active ≤ 10h' },
  { key: 'active_24h', label: 'Active ≤ 24h' },
  { key: 'active_7d', label: 'Active ≤ 7d' },
  { key: 'active_30d', label: 'Active ≤ 30d' },
  { key: 'inactive_7d', label: 'Inactive > 7d' },
  { key: 'inactive_30d', label: 'Inactive > 30d' },
  { key: 'with_username', label: 'Has @username' },
  { key: 'no_username', label: 'No @username' },
  { key: 'unknown', label: '0 Posts' },
];

function computeRecordStatus(record: MemberRecord, nowMs: number): ActivityStatus {
  if (record.total_messages_observed <= 0 || !record.last_observed_message_at) {
    return 'UNKNOWN';
  }
  const lastMs = new Date(record.last_observed_message_at).getTime();
  if (Number.isNaN(lastMs)) return 'UNKNOWN';
  const elapsedHours = Math.max(0, (nowMs - lastMs) / 3600000);
  if (elapsedHours <= 5) return 'ACTIVE_5H';
  if (elapsedHours <= 10) return 'ACTIVE_10H';
  if (elapsedHours <= 24) return 'ACTIVE_24H';
  if (elapsedHours <= 24 * 7) return 'ACTIVE_7D';
  if (elapsedHours <= 24 * 30) return 'ACTIVE_30D';
  return 'INACTIVE_30D_PLUS';
}

function recordMatchesFilter(
  record: MemberRecord,
  filter: FilterWindow,
  nowMs: number,
  earliestScannedMs: number | null
): boolean {
  if (filter === 'all') return true;
  if (filter === 'with_username') return Boolean(record.username);
  if (filter === 'no_username') return !record.username;
  if (filter === 'unknown') {
    return record.total_messages_observed === 0 || !record.last_observed_message_at;
  }

  if (!record.last_observed_message_at || record.total_messages_observed <= 0) {
    return false;
  }

  const lastMs = new Date(record.last_observed_message_at).getTime();
  if (Number.isNaN(lastMs)) return false;
  const elapsedHours = Math.max(0, (nowMs - lastMs) / 3600000);

  if (filter === 'active_5h') return elapsedHours <= 5;
  if (filter === 'active_10h') return elapsedHours <= 10;
  if (filter === 'active_24h') return elapsedHours <= 24;
  if (filter === 'active_7d') return elapsedHours <= 24 * 7;
  if (filter === 'active_30d') return elapsedHours <= 24 * 30;

  if (filter === 'inactive_7d') {
    if (earliestScannedMs !== null) {
      const coverageHours = (nowMs - earliestScannedMs) / 3600000;
      if (coverageHours < 24 * 7 && record.total_messages_observed === 0) return false;
    }
    return elapsedHours > 24 * 7;
  }

  if (filter === 'inactive_30d') {
    if (earliestScannedMs !== null) {
      const coverageHours = (nowMs - earliestScannedMs) / 3600000;
      if (coverageHours < 24 * 30 && record.total_messages_observed === 0) return false;
    }
    return elapsedHours > 24 * 30;
  }

  return false;
}

function formatRelativeTime(isoDate: string | null): string {
  if (!isoDate) return 'No posts observed';
  const diffMs = Date.now() - new Date(isoDate).getTime();
  const mins = Math.max(1, Math.floor(diffMs / 60000));
  if (mins < 60) return `${mins}m ago`;
  const hours = Math.floor(mins / 60);
  if (hours < 24) return `${hours}h ${mins % 60}m ago`;
  const days = Math.floor(hours / 24);
  return `${days}d ${hours % 24}h ago`;
}

function formatStatusLabel(status: ActivityStatus): { text: string; colorClass: string } {
  switch (status) {
    case 'ACTIVE_5H':
      return { text: 'Active ≤ 5h', colorClass: 'text-emerald-700 font-semibold' };
    case 'ACTIVE_10H':
      return { text: 'Active 5–10h', colorClass: 'text-emerald-700 font-medium' };
    case 'ACTIVE_24H':
      return { text: 'Active 10–24h', colorClass: 'text-teal-700 font-medium' };
    case 'ACTIVE_7D':
      return { text: 'Active 1–7d', colorClass: 'text-slate-700 font-medium' };
    case 'ACTIVE_30D':
      return { text: 'Active 7–30d', colorClass: 'text-amber-700 font-medium' };
    case 'INACTIVE_30D_PLUS':
      return { text: 'Inactive > 30d', colorClass: 'text-rose-700 font-medium' };
    case 'UNKNOWN':
    default:
      return { text: '0 Observed Posts', colorClass: 'text-slate-400' };
  }
}

function formatJobStatusStyle(status: string): string {
  switch (status) {
    case 'COMPLETED':
      return 'text-emerald-700 font-semibold';
    case 'PARTIAL':
    case 'NO_USER_RECORDS':
      return 'text-amber-700 font-semibold';
    case 'CONFIG_ERROR':
    case 'UNAUTHORIZED_SESSION':
    case 'USERNAME_NOT_FOUND':
    case 'RATE_LIMITED':
    case 'CONNECTION_ERROR':
    case 'RESTRICTED':
    case 'FAILED':
    case 'CANCELLED':
      return 'text-rose-700 font-semibold';
    default:
      return 'text-slate-700 font-medium';
  }
}

export default function App() {
  const [activeSection, setActiveSection] = useState<'extractor' | 'history' | 'bot'>('extractor');

  // Extraction state
  const [groupUrlInput, setGroupUrlInput] = useState('https://t.me/flashfreelancetoken');
  const [extractionPassword, setExtractionPassword] = useState('');
  const [showExtractionPassword, setShowExtractionPassword] = useState(false);
  const [passwordErrorMsg, setPasswordErrorMsg] = useState<string | null>(null);
  const [isExtracting, setIsExtracting] = useState(false);
  const [extractionError, setExtractionError] = useState<string | null>(null);
  const [jobProgressPhase, setJobProgressPhase] = useState<string | null>(null);
  const [jobProgressPercent, setJobProgressPercent] = useState<number>(0);

  // Loaded dataset state
  const [metadata, setMetadata] = useState<CommunityMetadata | null>(null);
  const [records, setRecords] = useState<MemberRecord[]>([]);
  const [extractionHistory, setExtractionHistory] = useState<ExtractionHistoryItem[]>([]);

  // Table filtering & sorting state
  const [selectedFilter, setSelectedFilter] = useState<FilterWindow>('all');
  const [sourceFilter, setSourceFilter] = useState<SourceCategoryFilter>('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [sortField, setSortField] = useState<'last_message' | 'messages' | 'user_id'>('last_message');
  const [sortAsc, setSortAsc] = useState(false);

  // Bot & access management state
  const [callerUsername, setCallerUsername] = useState<string>('@Bman_Dev');
  const [ownerAuthorized, setOwnerAuthorized] = useState(true);
  const [authorizedUsers, setAuthorizedUsers] = useState<AuthorizedUserEntry[]>([]);
  const [grantUsernameInput, setGrantUsernameInput] = useState('@bmanfc');
  const [grantRoleInput, setGrantRoleInput] = useState<'operator' | 'viewer'>('operator');
  const [botInput, setBotInput] = useState('');
  const [botMessages, setBotMessages] = useState<BotMessage[]>([
    {
      id: 'init-1',
      sender: 'bot',
      text:
        'TelePulse Community Analytics Bot\n' +
        'Owner: @Bman_Dev\n\n' +
        'Use /grant @username to authorize team members or run /extract <url> to inspect a public Telegram group.',
      timestamp: new Date().toISOString().slice(11, 19) + ' UTC',
      inlineButtons: [
        { label: 'Active ≤ 5h', command: '/active 5h' },
        { label: 'Active ≤ 24h', command: '/active 24h' },
        { label: 'Authorized Users', command: '/users' },
        { label: 'Stats', command: '/stats' },
      ],
    },
  ]);

  const getAuthHeaders = (overrideUsername?: string): Record<string, string> => {
    const activeUser = (overrideUsername ?? callerUsername).trim();
    const isOwner = activeUser.replace(/^@/, '').toLowerCase() === 'bman_dev' && ownerAuthorized;
    return {
      'Content-Type': 'application/json',
      'X-Owner-Authorized': isOwner ? 'true' : 'false',
      'X-Telegram-Username': activeUser,
    };
  };

  const fetchAuthorizedUsers = async () => {
    try {
      const res = await fetch('/api/access/users', {
        headers: { 'X-Owner-Authorized': 'true', 'X-Telegram-Username': '@Bman_Dev' },
      });
      if (res.ok) {
        const data = await res.json();
        if (Array.isArray(data.users)) {
          setAuthorizedUsers(data.users);
        }
      }
    } catch {
      // Ignore network errors on initial load
    }
  };

  const fetchExtractionHistory = async () => {
    try {
      const res = await fetch('/api/extractions', {
        headers: { 'X-Owner-Authorized': 'true', 'X-Telegram-Username': '@Bman_Dev' },
      });
      if (res.ok) {
        const data = await res.json();
        const list = Array.isArray(data.extractions)
          ? data.extractions
          : Array.isArray(data.history)
          ? data.history
          : [];
        setExtractionHistory(
          list.map((item: any) => ({
            ...item,
            extracted_record_count: Number(
              item.extracted_record_count ?? item.total_unique_records ?? 0
            ),
          }))
        );
      }
    } catch {
      // Ignore network errors on initial load
    }
  };

  const handleLoadHistoricalJob = async (jobId: number) => {
    setExtractionError(null);
    setPasswordErrorMsg(null);
    try {
      const res = await fetch(`/api/extractions/${jobId}`, {
        headers: { 'X-Owner-Authorized': 'true', 'X-Telegram-Username': '@Bman_Dev' },
      });
      const data = await res.json();
      if (!res.ok) {
        setExtractionError(data.error || `Could not load extraction #${jobId}`);
        return;
      }
      if (data.metadata && Array.isArray(data.records)) {
        const nowMs = Date.now();
        const recomputed = data.records.map((r: MemberRecord) => ({
          ...r,
          user_id: String(r.user_id),
          activity_status: computeRecordStatus(r, nowMs),
        }));
        const nextMeta: CommunityMetadata = {
          ...data.metadata,
          source_url: data.metadata.source_url || data.metadata.group_link || '',
          extracted_record_count: Number(
            data.metadata.extracted_record_count ??
              data.metadata.total_unique_records ??
              recomputed.length
          ),
        };
        setMetadata(nextMeta);
        setRecords(recomputed);
        if (nextMeta.source_url) {
          setGroupUrlInput(nextMeta.source_url);
        }
        setActiveSection('extractor');
      }
    } catch (err) {
      setExtractionError(err instanceof Error ? err.message : 'Failed to load saved extraction');
    }
  };

  useEffect(() => {
    fetchAuthorizedUsers();
    fetchExtractionHistory();
    fetch('/api/community', { headers: { 'X-Owner-Authorized': 'true' } })
      .then(async (res) => {
        if (!res.ok) return null;
        return res.json();
      })
      .then((data) => {
        if (data && data.metadata && Array.isArray(data.records)) {
          const nowMs = Date.now();
          const recomputed = data.records.map((r: MemberRecord) => ({
            ...r,
            user_id: String(r.user_id),
            activity_status: computeRecordStatus(r, nowMs),
          }));
          setMetadata({
            ...data.metadata,
            source_url: data.metadata.source_url || data.metadata.group_link || '',
            extracted_record_count: Number(
              data.metadata.extracted_record_count ??
                data.metadata.total_unique_records ??
                recomputed.length
            ),
          });
          setRecords(recomputed);
        }
      })
      .catch(() => {});
  }, []);

  useEffect(() => {
    if (!isExtracting) return;
    const interval = setInterval(async () => {
      try {
        const res = await fetch('/api/job/status', { headers: getAuthHeaders() });
        if (res.ok) {
          const status = await res.json();
          setJobProgressPhase(status.phase || status.detail || 'Running extraction...');
          setJobProgressPercent(status.progressPercent || 0);
        }
      } catch {
        // Ignore transient status poll errors
      }
    }, 600);
    return () => clearInterval(interval);
  }, [isExtracting, ownerAuthorized, callerUsername]);

  const handleGrantUser = async (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    const cleaned = grantUsernameInput.trim();
    if (!cleaned) return;
    try {
      const res = await fetch('/api/access/grant', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Owner-Authorized': 'true',
          'X-Telegram-Username': '@Bman_Dev',
        },
        body: JSON.stringify({ username: cleaned, role: grantRoleInput }),
      });
      const data = await res.json();
      if (res.ok && Array.isArray(data.users)) {
        setAuthorizedUsers(data.users);
        setGrantUsernameInput('');
      } else if (data.error) {
        setExtractionError(data.error);
      }
    } catch (err) {
      setExtractionError(err instanceof Error ? err.message : 'Failed to grant username');
    }
  };

  const handleRevokeUser = async (usernameToRevoke: string) => {
    try {
      const res = await fetch('/api/access/revoke', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Owner-Authorized': 'true',
          'X-Telegram-Username': '@Bman_Dev',
        },
        body: JSON.stringify({ username: usernameToRevoke }),
      });
      const data = await res.json();
      if (res.ok && Array.isArray(data.users)) {
        setAuthorizedUsers(data.users);
      }
    } catch {
      // Ignore error
    }
  };

  const handleRunExtraction = async (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    const trimmedLink = groupUrlInput.trim();
    if (!trimmedLink) {
      setExtractionError('Please provide a public Telegram group link (e.g. https://t.me/flashfreelancetoken).');
      return;
    }

    setIsExtracting(true);
    setExtractionError(null);
    setPasswordErrorMsg(null);
    setJobProgressPhase('Validating password & resolving Telegram group...');
    setJobProgressPercent(15);

    try {
      const response = await fetch('/api/extract', {
        method: 'POST',
        headers: getAuthHeaders(),
        body: JSON.stringify({
          groupLink: trimmedLink,
          groupUrl: trimmedLink,
          mode: 'REAL_TELEGRAM_EXTRACTION',
          password: extractionPassword,
        }),
      });
      const data = await response.json();
      if (!response.ok) {
        if (response.status === 401 || response.status === 429 || data.invalidPassword) {
          setExtractionPassword('');
          setPasswordErrorMsg(data.error || 'Incorrect extraction password. Please try again.');
        } else {
          setExtractionError(data.error || 'Extraction failed.');
        }
        if (data.partialResult && data.partialResult.metadata) {
          setMetadata(data.partialResult.metadata);
          setRecords(data.partialResult.records || []);
        }
        return;
      }

      const nowMs = Date.now();
      const freshRecords: MemberRecord[] = (data.records || []).map((r: MemberRecord) => ({
        ...r,
        user_id: String(r.user_id),
        activity_status: computeRecordStatus(r, nowMs),
      }));

      setMetadata({
        ...data.metadata,
        source_url: data.metadata?.source_url || data.metadata?.group_link || trimmedLink,
        extracted_record_count: Number(
          data.metadata?.extracted_record_count ??
            data.metadata?.total_unique_records ??
            freshRecords.length
        ),
      });
      setRecords(freshRecords);
      fetchExtractionHistory();
    } catch (err) {
      setExtractionError(err instanceof Error ? err.message : 'Network error during extraction.');
    } finally {
      setIsExtracting(false);
      setJobProgressPhase(null);
    }
  };

  const handleCancelExtraction = async () => {
    try {
      await fetch('/api/extract/cancel', {
        method: 'POST',
        headers: getAuthHeaders(),
      });
    } catch {
      // Ignore cancel error
    }
  };

  const nowMs = Date.now();
  const earliestScannedMs = useMemo(() => {
    if (!metadata?.earliest_message_at) return null;
    const ms = new Date(metadata.earliest_message_at).getTime();
    return Number.isNaN(ms) ? null : ms;
  }, [metadata]);

  const summaryCounts = useMemo(() => {
    const counts = {
      total: records.length,
      withUsername: 0,
      withoutUsername: 0,
      active5h: 0,
      active10h: 0,
      active24h: 0,
      active7d: 0,
      active30d: 0,
      inactive7d: 0,
      inactive30d: 0,
      unknown: 0,
      dirAndMsgs: 0,
      dirOnly: 0,
      msgsOnly: 0,
    };

    for (const r of records) {
      if (r.username) counts.withUsername += 1;
      else counts.withoutUsername += 1;

      if (r.source_method === 'directory_and_messages') counts.dirAndMsgs += 1;
      else if (r.source_method === 'directory_only') counts.dirOnly += 1;
      else if (r.source_method === 'messages_only') counts.msgsOnly += 1;

      if (recordMatchesFilter(r, 'active_5h', nowMs, earliestScannedMs)) counts.active5h += 1;
      if (recordMatchesFilter(r, 'active_10h', nowMs, earliestScannedMs)) counts.active10h += 1;
      if (recordMatchesFilter(r, 'active_24h', nowMs, earliestScannedMs)) counts.active24h += 1;
      if (recordMatchesFilter(r, 'active_7d', nowMs, earliestScannedMs)) counts.active7d += 1;
      if (recordMatchesFilter(r, 'active_30d', nowMs, earliestScannedMs)) counts.active30d += 1;
      if (recordMatchesFilter(r, 'inactive_7d', nowMs, earliestScannedMs)) counts.inactive7d += 1;
      if (recordMatchesFilter(r, 'inactive_30d', nowMs, earliestScannedMs)) counts.inactive30d += 1;
      if (recordMatchesFilter(r, 'unknown', nowMs, earliestScannedMs)) counts.unknown += 1;
    }

    return counts;
  }, [records, nowMs, earliestScannedMs]);

  const filteredRecords = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return records
      .filter((r) => {
        if (!recordMatchesFilter(r, selectedFilter, nowMs, earliestScannedMs)) return false;
        if (sourceFilter !== 'all' && r.source_method !== sourceFilter) return false;
        if (!q) return true;
        const uname = (r.username || '').toLowerCase();
        const dname = r.display_name.toLowerCase();
        const uid = String(r.user_id);
        return uname.includes(q) || dname.includes(q) || uid.includes(q);
      })
      .sort((a, b) => {
        if (sortField === 'messages') {
          return sortAsc
            ? a.total_messages_observed - b.total_messages_observed
            : b.total_messages_observed - a.total_messages_observed;
        }
        if (sortField === 'user_id') {
          const cmp = String(a.user_id).localeCompare(String(b.user_id), undefined, { numeric: true });
          return sortAsc ? cmp : -cmp;
        }
        const aTime = a.last_observed_message_at ? new Date(a.last_observed_message_at).getTime() : -1;
        const bTime = b.last_observed_message_at ? new Date(b.last_observed_message_at).getTime() : -1;
        if (aTime !== bTime) {
          return sortAsc ? aTime - bTime : bTime - aTime;
        }
        return String(a.user_id).localeCompare(String(b.user_id), undefined, { numeric: true });
      });
  }, [records, selectedFilter, sourceFilter, searchQuery, sortField, sortAsc, nowMs, earliestScannedMs]);

  const downloadBlob = (blob: Blob, filename: string) => {
    const objectUrl = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = objectUrl;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
  };

  const triggerDownload = async (format: 'csv' | 'txt' | 'usernames', jobId?: number) => {
    const cleanHandle = (metadata?.handle || 'telegram').replace(/^@/, '') || 'telegram';

    // When downloading the currently loaded dataset, generate the file directly in-memory
    // so downloads never hit cross-site iframe cookie checks and always match active filters.
    if (!jobId && records.length > 0) {
      if (format === 'usernames') {
        const seen = new Set<string>();
        const usernamesOnly: string[] = [];
        for (const r of filteredRecords) {
          const raw = typeof r.username === 'string' ? r.username.trim() : '';
          if (!raw) continue;
          const normalized = raw.startsWith('@') ? raw : `@${raw}`;
          const lower = normalized.toLowerCase();
          if (!seen.has(lower)) {
            seen.add(lower);
            usernamesOnly.push(normalized);
          }
        }
        const blob = new Blob([usernamesOnly.join('\n')], { type: 'text/plain;charset=utf-8' });
        downloadBlob(blob, `telepulse_${cleanHandle}_usernames_${selectedFilter}.txt`);
        return;
      }

      if (format === 'csv') {
        const header = [
          'user_id',
          'username',
          'display_name',
          'group_id',
          'group_name',
          'activity_status',
          'total_messages_observed',
          'first_observed_message_utc',
          'last_observed_message_utc',
          'in_participant_directory',
          'source_method',
          'completeness_classification',
          'job_id',
        ].join(',');
        const csvLines = filteredRecords.map((r) =>
          [
            String(r.user_id),
            r.username || '',
            `"${(r.display_name || '').replace(/"/g, '""')}"`,
            String(r.group_id),
            `"${(r.group_name || '').replace(/"/g, '""')}"`,
            r.activity_status,
            r.total_messages_observed,
            r.first_observed_message_at || 'NONE',
            r.last_observed_message_at || 'NONE',
            r.in_participant_directory ? 'TRUE' : 'FALSE',
            r.source_method,
            `"${(metadata?.completeness_classification || '').replace(/"/g, '""')}"`,
            metadata?.job_id ?? 1,
          ].join(',')
        );
        const csvContent = '\uFEFF' + [header, ...csvLines].join('\n');
        const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8' });
        downloadBlob(blob, `telepulse_${cleanHandle}_${selectedFilter}.csv`);
        return;
      }

      if (format === 'txt') {
        const lines = [
          `# TelePulse Authorized Non-Member Community Analytics Export`,
          `# Job ID: ${metadata?.job_id ?? 1}`,
          `# Joined Target Group: FALSE (Strict Non-Member Mode)`,
          `# Completeness Classification: ${metadata?.completeness_classification || ''}`,
          `# Community: ${metadata?.group_name || ''} (${metadata?.handle || ''})`,
          `# Applied Filter: ${selectedFilter.toUpperCase()}`,
          `# Total Exported Records: ${filteredRecords.length}`,
          `# Generated At: ${new Date().toISOString()}`,
          `# Format: username_or_id | display_name | activity_status | directory | messages_observed | last_message_utc`,
          `----------------------------------------------------------------------------------------------------------`,
          ...filteredRecords.map((r) => {
            const handleOrId = (r.username || `id:${r.user_id}`).padEnd(24, ' ');
            const name = r.display_name.slice(0, 26).padEnd(27, ' ');
            const status = r.activity_status.padEnd(18, ' ');
            const dirFlag = (r.in_participant_directory ? 'DIR:YES' : 'DIR:NO').padEnd(8, ' ');
            const msgs = `msgs:${r.total_messages_observed}`.padEnd(10, ' ');
            const last = r.last_observed_message_at
              ? r.last_observed_message_at.slice(0, 16).replace('T', ' ') + ' UTC'
              : 'NO_OBSERVED_MESSAGES';
            return `${handleOrId} | ${name} | ${status} | ${dirFlag} | ${msgs} | ${last}`;
          }),
        ];
        const blob = new Blob([lines.join('\n')], { type: 'text/plain;charset=utf-8' });
        downloadBlob(blob, `telepulse_${cleanHandle}_${selectedFilter}.txt`);
        return;
      }
    }

    // Historical job export: fetch with credentials included so iframe session cookies are sent
    const jobParam = jobId ? `&job_id=${jobId}` : '';
    const sourceParam =
      format === 'usernames' && sourceFilter !== 'all'
        ? `&source=${encodeURIComponent(sourceFilter)}`
        : '';
    const url = `/api/export/${format}?filter=${encodeURIComponent(selectedFilter)}&authorized=true${sourceParam}${jobParam}`;
    const ext = format === 'csv' ? 'csv' : 'txt';
    const prefix = format === 'usernames' ? 'telepulse_usernames_only' : 'telepulse_members';

    try {
      const res = await fetch(url, { credentials: 'include' });
      if (!res.ok) {
        setExtractionError(`Export failed (HTTP ${res.status}).`);
        return;
      }
      const text = await res.text();
      if (text.trimStart().toLowerCase().startsWith('<!doctype html')) {
        setExtractionError('Browser blocked download cookie. Open the job with "View" first, then click Extract Usernames.');
        return;
      }
      const mime = format === 'csv' ? 'text/csv;charset=utf-8' : 'text/plain;charset=utf-8';
      downloadBlob(new Blob([text], { type: mime }), `${prefix}_${selectedFilter}.${ext}`);
    } catch (err: any) {
      setExtractionError(err?.message || 'Failed to download export file.');
    }
  };

  const handleDownloadProjectZip = async () => {
    try {
      const res = await fetch('/api/download-pterodactyl-fixed-zip', { credentials: 'include' });
      if (!res.ok) {
        setExtractionError(`ZIP download failed (HTTP ${res.status}).`);
        return;
      }
      const contentType = (res.headers.get('content-type') || '').toLowerCase();
      if (contentType.includes('text/html')) {
        setExtractionError('Browser blocked ZIP download cookie in embedded view.');
        return;
      }
      const blob = await res.blob();
      downloadBlob(blob, 'telepulse_pterodactyl_fixed.zip');
    } catch (err: any) {
      setExtractionError(err?.message || 'Failed to download project ZIP.');
    }
  };

  const sendBotCommand = async (rawCommand: string) => {
    const cmdText = rawCommand.trim();
    if (!cmdText) return;

    const nowStr = new Date().toISOString().slice(11, 19) + ' UTC';
    const userMsg: BotMessage = {
      id: `u-${Date.now()}`,
      sender: 'user',
      callerLabel: callerUsername,
      text: cmdText,
      timestamp: nowStr,
    };
    setBotMessages((prev) => [...prev, userMsg]);
    setBotInput('');

    const normalizedCaller = callerUsername.trim().replace(/^@/, '').toLowerCase();
    const isOwnerCaller = normalizedCaller === 'bman_dev' && ownerAuthorized;
    const grantedEntry = authorizedUsers.find((u) => u.username_lower === normalizedCaller);
    const isAuthorizedCaller = isOwnerCaller || Boolean(grantedEntry);

    if (!isAuthorizedCaller) {
      const displayCaller = callerUsername.trim().startsWith('@')
        ? callerUsername.trim()
        : callerUsername.trim()
        ? `@${callerUsername.trim()}`
        : 'no @username set';
      const reply: BotMessage = {
        id: `b-${Date.now() + 1}`,
        sender: 'bot',
        text:
          `Access Restricted\n\n` +
          `Your Telegram account (${displayCaller}) is not authorized to use this bot.\n\n` +
          `Please message @Bman_Dev to request access.\n` +
          `Once @Bman_Dev runs /grant ${displayCaller.startsWith('@') ? displayCaller : '@your_username'}, press /start again.`,
        timestamp: nowStr,
        inlineButtons: [
          { label: 'Message @Bman_Dev for Access', command: '/start', url: 'https://t.me/Bman_Dev' },
        ],
      };
      setBotMessages((prev) => [...prev, reply]);
      return;
    }

    const parts = cmdText.split(/\s+/);
    const baseCmd = parts[0].toLowerCase();
    const arg = parts[1] || '';

    if (baseCmd === '/grant') {
      if (!isOwnerCaller) {
        setBotMessages((prev) => [
          ...prev,
          {
            id: `b-${Date.now() + 1}`,
            sender: 'bot',
            text: 'Owner Permission Required: Only @Bman_Dev can run /grant.',
            timestamp: nowStr,
          },
        ]);
        return;
      }
      if (!arg) {
        setBotMessages((prev) => [
          ...prev,
          {
            id: `b-${Date.now() + 1}`,
            sender: 'bot',
            text: 'Usage: /grant @username [operator|viewer]\nExample: /grant @bmanfc',
            timestamp: nowStr,
          },
        ]);
        return;
      }
      const roleArg = parts[2]?.toLowerCase() === 'viewer' ? 'viewer' : 'operator';
      const res = await fetch('/api/access/grant', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Owner-Authorized': 'true',
          'X-Telegram-Username': '@Bman_Dev',
        },
        body: JSON.stringify({ username: arg, role: roleArg }),
      });
      const data = await res.json();
      if (res.ok) {
        setAuthorizedUsers(data.users || []);
        setBotMessages((prev) => [
          ...prev,
          {
            id: `b-${Date.now() + 1}`,
            sender: 'bot',
            text:
              `Access Granted: ${data.granted.username}\n` +
              `Role: ${data.granted.role}\n` +
              `When ${data.granted.username} runs /start, the bot verifies their username automatically.`,
            timestamp: nowStr,
            inlineButtons: [{ label: 'List Authorized Users (/users)', command: '/users' }],
          },
        ]);
      }
      return;
    }

    if (baseCmd === '/revoke') {
      if (!isOwnerCaller || !arg) return;
      const res = await fetch('/api/access/revoke', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Owner-Authorized': 'true',
          'X-Telegram-Username': '@Bman_Dev',
        },
        body: JSON.stringify({ username: arg }),
      });
      const data = await res.json();
      setAuthorizedUsers(data.users || []);
      setBotMessages((prev) => [
        ...prev,
        {
          id: `b-${Date.now() + 1}`,
          sender: 'bot',
          text: data.revoked || data.removed ? `Access revoked for ${arg}.` : `No entry found for ${arg}.`,
          timestamp: nowStr,
        },
      ]);
      return;
    }

    if (baseCmd === '/users') {
      const lines = [
        'Authorized Telegram Users',
        '• @Bman_Dev | role=owner | status=Verified Owner',
        ...authorizedUsers.map(
          (u) => `• ${u.username} | role=${u.role} | status=${u.verified ? 'Verified' : 'Verifies on /start'}`
        ),
      ];
      setBotMessages((prev) => [
        ...prev,
        {
          id: `b-${Date.now() + 1}`,
          sender: 'bot',
          text: lines.join('\n'),
          timestamp: nowStr,
        },
      ]);
      return;
    }

    if (baseCmd === '/stats') {
      const replyText = metadata
        ? `Community Summary: ${metadata.group_name} (${metadata.handle})\n` +
          `• Total Extracted Records: ${summaryCounts.total}\n` +
          `• With @username: ${summaryCounts.withUsername} | Without @username: ${summaryCounts.withoutUsername}\n` +
          `• Active ≤ 5h: ${summaryCounts.active5h} | Active ≤ 24h: ${summaryCounts.active24h} | Active ≤ 7d: ${summaryCounts.active7d}\n` +
          `• Inactive > 7d: ${summaryCounts.inactive7d} | Inactive > 30d: ${summaryCounts.inactive30d}`
        : 'No dataset loaded yet. Run an extraction from the Community Extractor workspace first.';
      setBotMessages((prev) => [
        ...prev,
        { id: `b-${Date.now() + 1}`, sender: 'bot', text: replyText, timestamp: nowStr },
      ]);
      return;
    }

    if (baseCmd === '/active' || baseCmd === '/inactive') {
      const win = (arg || (baseCmd === '/active' ? '24h' : '7d')).toLowerCase();
      const filterMap: Record<string, FilterWindow> = {
        '5h': 'active_5h',
        '10h': 'active_10h',
        '24h': 'active_24h',
        '7d': baseCmd === '/active' ? 'active_7d' : 'inactive_7d',
        '30d': baseCmd === '/active' ? 'active_30d' : 'inactive_30d',
      };
      const fk = filterMap[win] || 'active_24h';
      setSelectedFilter(fk);
      const matched = records.filter((r) => recordMatchesFilter(r, fk, Date.now(), earliestScannedMs));
      const preview = matched
        .slice(0, 8)
        .map((r, i) => `${i + 1}. ${r.username || `id:${r.user_id}`} (${r.display_name}) — ${r.total_messages_observed} msgs`)
        .join('\n');
      setBotMessages((prev) => [
        ...prev,
        {
          id: `b-${Date.now() + 1}`,
          sender: 'bot',
          text: `Filter ${fk} matched ${matched.length} of ${records.length} members.\n${preview || 'No matching members.'}`,
          timestamp: nowStr,
        },
      ]);
      return;
    }

    setBotMessages((prev) => [
      ...prev,
      {
        id: `b-${Date.now() + 1}`,
        sender: 'bot',
        text:
          `Verified Access (${callerUsername})\n` +
          `Available commands: /stats, /active 5h, /active 24h, /inactive 7d, /users, /grant @username, /revoke @username`,
        timestamp: nowStr,
      },
    ]);
  };

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900 flex flex-col">
      {/* Top Navigation Bar */}
      <header className="bg-white border-b border-slate-200 sticky top-0 z-30">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 h-16 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3 min-w-0">
            <div className="w-9 h-9 rounded-lg bg-slate-900 text-white flex items-center justify-center font-mono font-bold text-sm shrink-0">
              TP
            </div>
            <div className="truncate">
              <div className="flex items-center gap-2">
                <span className="font-bold text-base tracking-tight text-slate-900">TelePulse</span>
                <span className="text-xs text-slate-400 hidden sm:inline">/</span>
                <span className="text-xs font-medium text-slate-500 hidden sm:inline">
                  Community Analytics
                </span>
              </div>
            </div>
          </div>

          <nav className="flex items-center gap-1 bg-slate-100 p-1 rounded-lg">
            <button
              type="button"
              onClick={() => setActiveSection('extractor')}
              className={`px-3 py-1.5 rounded-md text-xs font-medium transition-colors whitespace-nowrap shrink-0 flex items-center gap-1.5 ${
                activeSection === 'extractor'
                  ? 'bg-white text-slate-900 shadow-xs'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              <Users className="w-3.5 h-3.5" />
              Extractor
            </button>
            <button
              type="button"
              onClick={() => setActiveSection('history')}
              className={`px-3 py-1.5 rounded-md text-xs font-medium transition-colors whitespace-nowrap shrink-0 flex items-center gap-1.5 ${
                activeSection === 'history'
                  ? 'bg-white text-slate-900 shadow-xs'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              <History className="w-3.5 h-3.5" />
              Saved Extractions
              <span className="font-mono tabular-nums text-[11px] text-slate-500">
                ({extractionHistory.length})
              </span>
            </button>
            <button
              type="button"
              onClick={() => setActiveSection('bot')}
              className={`px-3 py-1.5 rounded-md text-xs font-medium transition-colors whitespace-nowrap shrink-0 flex items-center gap-1.5 ${
                activeSection === 'bot'
                  ? 'bg-white text-slate-900 shadow-xs'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              <ShieldCheck className="w-3.5 h-3.5" />
              Bot Access
            </button>
          </nav>

          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={handleDownloadProjectZip}
              className="px-3 py-1.5 text-xs font-medium text-slate-700 bg-slate-100 border border-slate-300 rounded-lg hover:bg-slate-200 transition-colors flex items-center gap-1.5 whitespace-nowrap shrink-0"
              title="Download deployable project ZIP (Render + Pterodactyl ready)"
            >
              <Download className="w-3.5 h-3.5 text-slate-700" />
              <span className="hidden md:inline">Project ZIP</span>
            </button>
            <button
              type="button"
              onClick={() => triggerDownload('usernames')}
              disabled={summaryCounts.withUsername === 0}
              className="px-3 py-1.5 text-xs font-medium text-indigo-700 bg-indigo-50 border border-indigo-200 rounded-lg hover:bg-indigo-100 disabled:opacity-40 transition-colors flex items-center gap-1.5 whitespace-nowrap shrink-0"
              title="Download a plain .txt file containing ONLY @usernames (nothing else)"
            >
              <AtSign className="w-3.5 h-3.5 text-indigo-600" />
              Extract Usernames
            </button>
            <button
              type="button"
              onClick={() => triggerDownload('csv')}
              disabled={records.length === 0}
              className="px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 rounded-lg hover:bg-slate-50 disabled:opacity-40 transition-colors flex items-center gap-1.5 whitespace-nowrap shrink-0"
            >
              <FileSpreadsheet className="w-3.5 h-3.5 text-emerald-700" />
              Export CSV
            </button>
            <button
              type="button"
              onClick={() => triggerDownload('txt')}
              disabled={records.length === 0}
              className="px-3 py-1.5 text-xs font-medium text-white bg-slate-900 rounded-lg hover:bg-slate-800 disabled:opacity-40 transition-colors flex items-center gap-1.5 whitespace-nowrap shrink-0"
            >
              <FileText className="w-3.5 h-3.5" />
              Export TXT
            </button>
          </div>
        </div>
      </header>

      <main className="max-w-7xl w-full mx-auto px-4 sm:px-6 lg:px-8 py-6 space-y-6 flex-1">
        {/* WORKSPACE 1: COMMUNITY EXTRACTOR */}
        {activeSection === 'extractor' && (
          <>
            {/* Extraction Input & Password Card */}
            <section className="bg-white border border-slate-200 rounded-xl p-5 sm:p-6">
              <div className="max-w-2xl">
                <h1 className="text-base font-bold text-slate-900">
                  Extract Public Telegram Community
                </h1>
                <p className="text-xs text-slate-500 mt-1">
                  Enter a public Telegram group URL or <code className="font-mono">@username</code> and your extraction password to scan members and message activity without joining the group.
                </p>

                <form onSubmit={handleRunExtraction} className="mt-4 space-y-3.5">
                  {/* 1. Telegram Group URL Input */}
                  <div>
                    <label
                      htmlFor="telegram-group-url-input"
                      className="block text-xs font-semibold text-slate-700 mb-1.5"
                    >
                      Telegram Group URL or @Username
                    </label>
                    <input
                      id="telegram-group-url-input"
                      type="text"
                      value={groupUrlInput}
                      onChange={(e) => setGroupUrlInput(e.target.value)}
                      placeholder="https://t.me/your_public_group or @group_handle"
                      className="w-full px-3.5 py-2 text-sm bg-white border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-slate-900/10 focus:border-slate-900 font-mono"
                    />
                    <div className="flex flex-wrap items-center gap-1.5 mt-1.5">
                      <span className="text-[11px] text-slate-400">Quick fill:</span>
                      {[
                        'https://t.me/flashfreelancetoken',
                        'https://t.me/python',
                        'https://t.me/telegram',
                      ].map((sample) => (
                        <button
                          key={sample}
                          type="button"
                          onClick={() => setGroupUrlInput(sample)}
                          className="text-[11px] font-mono text-slate-600 hover:text-slate-900 bg-slate-100 hover:bg-slate-200 px-2 py-0.5 rounded transition-colors"
                        >
                          {sample.replace('https://t.me/', '@')}
                        </button>
                      ))}
                    </div>
                  </div>

                  {/* 2. Extraction Password Input (Directly below URL input and above Extract button) */}
                  <div>
                    <label
                      htmlFor="extraction-password-input"
                      className="block text-xs font-semibold text-slate-700 mb-1.5"
                    >
                      Extraction Password
                    </label>
                    <div className="relative">
                      <Lock className="w-4 h-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                      <input
                        id="extraction-password-input"
                        type={showExtractionPassword ? 'text' : 'password'}
                        value={extractionPassword}
                        onChange={(e) => {
                          setExtractionPassword(e.target.value);
                          if (passwordErrorMsg) setPasswordErrorMsg(null);
                        }}
                        placeholder="Enter extraction password"
                        autoComplete="off"
                        className={`w-full pl-10 pr-20 py-2 text-sm bg-white border rounded-lg focus:outline-none focus:ring-2 font-mono ${
                          passwordErrorMsg
                            ? 'border-rose-500 focus:ring-rose-500/20 focus:border-rose-600'
                            : 'border-slate-300 focus:ring-slate-900/10 focus:border-slate-900'
                        }`}
                      />
                      <button
                        type="button"
                        onClick={() => setShowExtractionPassword((prev) => !prev)}
                        className="absolute right-2.5 top-1/2 -translate-y-1/2 px-2 py-1 text-xs font-medium text-slate-600 hover:text-slate-900 rounded flex items-center gap-1"
                        aria-label={showExtractionPassword ? 'Hide password' : 'Show password'}
                      >
                        {showExtractionPassword ? (
                          <>
                            <EyeOff className="w-3.5 h-3.5" />
                            Hide
                          </>
                        ) : (
                          <>
                            <Eye className="w-3.5 h-3.5" />
                            Show
                          </>
                        )}
                      </button>
                    </div>

                    {passwordErrorMsg && (
                      <div
                        role="alert"
                        className="mt-2 p-2.5 bg-rose-50 border border-rose-200 rounded-lg flex items-center gap-2 text-xs text-rose-800 font-medium"
                      >
                        <AlertCircle className="w-4 h-4 text-rose-600 shrink-0" />
                        <span>{passwordErrorMsg}</span>
                      </div>
                    )}
                  </div>

                  {/* 3. Extract Action Button */}
                  <div className="flex items-center gap-2 pt-1">
                    <button
                      type="submit"
                      disabled={isExtracting}
                      className="px-5 py-2.5 text-xs font-semibold text-white bg-slate-900 hover:bg-slate-800 disabled:opacity-50 rounded-lg transition-colors flex items-center gap-2 whitespace-nowrap shrink-0"
                    >
                      <RefreshCw className={`w-3.5 h-3.5 ${isExtracting ? 'animate-spin' : ''}`} />
                      {isExtracting ? 'Extracting Community...' : 'Extract'}
                    </button>

                    {isExtracting && (
                      <button
                        type="button"
                        onClick={handleCancelExtraction}
                        className="px-3.5 py-2.5 text-xs font-medium text-rose-700 bg-rose-50 border border-rose-200 hover:bg-rose-100 rounded-lg transition-colors flex items-center gap-1.5 whitespace-nowrap shrink-0"
                      >
                        <XCircle className="w-3.5 h-3.5" />
                        Cancel
                      </button>
                    )}
                  </div>
                </form>

                {isExtracting && (
                  <div className="mt-4 p-3 bg-slate-50 border border-slate-200 rounded-lg space-y-1.5">
                    <div className="flex items-center justify-between text-xs text-slate-700 font-mono tabular-nums">
                      <span>{jobProgressPhase || 'Running extraction...'}</span>
                      <span>{jobProgressPercent}%</span>
                    </div>
                    <div className="w-full h-1.5 bg-slate-200 rounded-full overflow-hidden">
                      <div
                        className="h-full bg-slate-900 transition-all duration-300"
                        style={{ width: `${Math.max(8, jobProgressPercent)}%` }}
                      />
                    </div>
                  </div>
                )}

                {extractionError && (
                  <div className="mt-4 p-3 bg-rose-50 border border-rose-200 rounded-lg flex items-start gap-2.5 text-xs text-rose-900">
                    <AlertCircle className="w-4 h-4 text-rose-600 shrink-0 mt-0.5" />
                    <div className="font-medium">{extractionError}</div>
                  </div>
                )}
              </div>
            </section>

            {/* Active Community Context & Extraction Diagnostics */}
            {metadata && (
              <section className="bg-white border border-slate-200 rounded-xl p-4 sm:px-6 space-y-3">
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
                  <div className="space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <h2 className="text-sm font-bold text-slate-900">{metadata.group_name}</h2>
                      <span className="text-xs font-mono text-slate-500">{metadata.handle}</span>
                      <span className="text-slate-300">·</span>
                      <span
                        className={`text-xs font-mono tabular-nums ${formatJobStatusStyle(
                          metadata.job_status
                        )}`}
                      >
                        {metadata.job_status}
                      </span>
                    </div>
                    <div className="text-xs text-slate-500 font-mono tabular-nums flex flex-wrap items-center gap-x-4 gap-y-1">
                      <span>
                        Group ID:{' '}
                        {metadata.group_id && metadata.group_id !== '0'
                          ? metadata.group_id
                          : '0 (Unresolved)'}
                      </span>
                      <span>
                        DirectoryRetrieved:{' '}
                        {metadata.directory_participants_retrieved ??
                          metadata.extraction_diagnostics?.records_retrieved.directory_records ??
                          0}
                      </span>
                      <span>Messages Scanned: {metadata.messages_scanned}</span>
                      <span>
                        Extracted: {metadata.extracted_at.slice(0, 19).replace('T', ' ')} UTC
                      </span>
                    </div>
                  </div>

                  <div className="flex items-center gap-2 shrink-0">
                    {metadata.source_url && (
                      <a
                        href={metadata.source_url}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="px-3 py-1.5 text-xs font-medium text-slate-700 bg-slate-100 hover:bg-slate-200 rounded-lg transition-colors inline-flex items-center gap-1.5 whitespace-nowrap"
                      >
                        Open in Telegram
                        <ExternalLink className="w-3.5 h-3.5" />
                      </a>
                    )}
                  </div>
                </div>

                {/* Diagnostic Telemetry Breakdown */}
                <div className="pt-3 border-t border-slate-100 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
                  <div className="p-2.5 bg-slate-50 rounded-lg border border-slate-200/70">
                    <div className="text-[11px] text-slate-500 font-medium">Telethon Session</div>
                    <div className="font-mono text-slate-900 font-semibold mt-0.5">
                      {metadata.extraction_diagnostics ? (
                        metadata.extraction_diagnostics.telethon_authorized ? (
                          <span className="text-emerald-700">Connected & Authorized</span>
                        ) : metadata.extraction_diagnostics.telethon_connected ? (
                          <span className="text-rose-700">Connected · Unauthorized</span>
                        ) : metadata.extraction_diagnostics.mtproto_credentials_configured ? (
                          <span className="text-rose-700">Connection Failed</span>
                        ) : (
                          <span className="text-rose-700">Not Configured (.env)</span>
                        )
                      ) : metadata.mtproto_configured ? (
                        <span className="text-emerald-700">Connected & Authorized</span>
                      ) : (
                        <span className="text-amber-700">Not Configured</span>
                      )}
                    </div>
                  </div>

                  <div className="p-2.5 bg-slate-50 rounded-lg border border-slate-200/70">
                    <div className="text-[11px] text-slate-500 font-medium">Username Resolution</div>
                    <div className="font-mono text-slate-900 font-semibold mt-0.5 truncate">
                      {metadata.group_id && metadata.group_id !== '0' ? (
                        <span className="text-emerald-700">
                          Resolved (ID: {metadata.group_id})
                        </span>
                      ) : (
                        <span className="text-rose-700">
                          Unresolved (
                          {metadata.extraction_diagnostics?.rpc_exception_class ||
                            metadata.job_status}
                          )
                        </span>
                      )}
                    </div>
                  </div>

                  <div className="p-2.5 bg-slate-50 rounded-lg border border-slate-200/70">
                    <div className="text-[11px] text-slate-500 font-medium">
                      Participant Directory
                    </div>
                    <div
                      className="font-mono text-slate-800 mt-0.5 truncate"
                      title={
                        metadata.participant_directory_status ||
                        metadata.directory_status ||
                        'UNKNOWN'
                      }
                    >
                      {metadata.participant_directory_status ||
                        metadata.directory_status ||
                        'UNKNOWN'}
                    </div>
                  </div>

                  <div className="p-2.5 bg-slate-50 rounded-lg border border-slate-200/70">
                    <div className="text-[11px] text-slate-500 font-medium">Message History</div>
                    <div
                      className="font-mono text-slate-800 mt-0.5 truncate"
                      title={metadata.message_history_status || 'UNKNOWN'}
                    >
                      {metadata.message_history_status || 'UNKNOWN'}
                    </div>
                  </div>
                </div>

                {(metadata.diagnostic_notice ||
                  metadata.extraction_diagnostics?.rpc_exception_class) && (
                  <div
                    className={`p-3 rounded-lg border text-xs space-y-1 ${
                      metadata.job_status === 'COMPLETED'
                        ? 'bg-emerald-50/60 border-emerald-200 text-emerald-950'
                        : metadata.job_status === 'PARTIAL' ||
                          metadata.job_status === 'NO_USER_RECORDS'
                        ? 'bg-amber-50/70 border-amber-200 text-amber-950'
                        : 'bg-rose-50/70 border-rose-200 text-rose-950'
                    }`}
                  >
                    {metadata.extraction_diagnostics?.rpc_exception_class && (
                      <div className="font-mono font-semibold">
                        Telegram RPC Exception:{' '}
                        {metadata.extraction_diagnostics.rpc_exception_class}
                        {metadata.extraction_diagnostics.rpc_safe_error_message
                          ? ` — ${metadata.extraction_diagnostics.rpc_safe_error_message}`
                          : ''}
                      </div>
                    )}
                    {metadata.diagnostic_notice && <div>{metadata.diagnostic_notice}</div>}
                  </div>
                )}
              </section>
            )}

            {/* KPI Summary Strip */}
            <section className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-px bg-slate-200 border border-slate-200 rounded-xl overflow-hidden">
              <div className="bg-white p-4">
                <div className="text-xs text-slate-500">Total Extracted</div>
                <div className="text-xl font-bold text-slate-900 font-mono tabular-nums mt-1">
                  {summaryCounts.total}
                </div>
                <div className="text-[11px] text-slate-500 mt-0.5 font-mono tabular-nums">
                  {summaryCounts.withUsername} @user · {summaryCounts.withoutUsername} no @user
                </div>
              </div>
              <div className="bg-white p-4">
                <div className="text-xs text-slate-500">Active ≤ 5h</div>
                <div className="text-xl font-bold text-emerald-700 font-mono tabular-nums mt-1">
                  {summaryCounts.active5h}
                </div>
                <div className="text-[11px] text-slate-500 mt-0.5">Posted within 5h</div>
              </div>
              <div className="bg-white p-4">
                <div className="text-xs text-slate-500">Active ≤ 24h</div>
                <div className="text-xl font-bold text-teal-700 font-mono tabular-nums mt-1">
                  {summaryCounts.active24h}
                </div>
                <div className="text-[11px] text-slate-500 mt-0.5">Posted within 24h</div>
              </div>
              <div className="bg-white p-4">
                <div className="text-xs text-slate-500">Active ≤ 7d</div>
                <div className="text-xl font-bold text-slate-900 font-mono tabular-nums mt-1">
                  {summaryCounts.active7d}
                </div>
                <div className="text-[11px] text-slate-500 mt-0.5">Posted within 7d</div>
              </div>
              <div className="bg-white p-4">
                <div className="text-xs text-slate-500">Inactive &gt; 7d</div>
                <div className="text-xl font-bold text-amber-700 font-mono tabular-nums mt-1">
                  {summaryCounts.inactive7d}
                </div>
                <div className="text-[11px] text-slate-500 mt-0.5">Last post &gt; 7d ago</div>
              </div>
              <div className="bg-white p-4">
                <div className="text-xs text-slate-500">Inactive &gt; 30d</div>
                <div className="text-xl font-bold text-rose-700 font-mono tabular-nums mt-1">
                  {summaryCounts.inactive30d}
                </div>
                <div className="text-[11px] text-slate-500 mt-0.5">Last post &gt; 30d ago</div>
              </div>
            </section>

            {/* Member Records Table & Filters */}
            <section className="bg-white border border-slate-200 rounded-xl overflow-hidden">
              <div className="p-4 border-b border-slate-200 space-y-3">
                {/* Filter Tabs */}
                <div className="flex flex-wrap items-center gap-1 p-1 bg-slate-100 rounded-lg">
                  {FILTER_OPTIONS.map((opt) => (
                    <button
                      key={opt.key}
                      type="button"
                      onClick={() => setSelectedFilter(opt.key)}
                      className={`px-2.5 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                        selectedFilter === opt.key
                          ? 'bg-white text-slate-900 shadow-xs'
                          : 'text-slate-600 hover:text-slate-900'
                      }`}
                    >
                      {opt.label}
                    </button>
                  ))}
                </div>

                {/* Search & Source Breakdown */}
                <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
                  <div className="relative flex-1 max-w-md">
                    <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
                    <input
                      type="text"
                      value={searchQuery}
                      onChange={(e) => setSearchQuery(e.target.value)}
                      placeholder="Search by @username, display name, or User ID..."
                      className="w-full pl-9 pr-3 py-1.5 text-xs bg-slate-50 border border-slate-200 rounded-lg focus:outline-none focus:bg-white focus:border-slate-400"
                    />
                  </div>

                  <div className="flex flex-wrap items-center gap-1.5 text-xs text-slate-600">
                    <span className="text-slate-400 mr-1">Source:</span>
                    {[
                      { key: 'all', label: `All (${summaryCounts.total})` },
                      { key: 'directory_and_messages', label: `Dir + Msgs (${summaryCounts.dirAndMsgs})` },
                      { key: 'directory_only', label: `Directory Only (${summaryCounts.dirOnly})` },
                      { key: 'messages_only', label: `Messages Only (${summaryCounts.msgsOnly})` },
                    ].map((src) => (
                      <button
                        key={src.key}
                        type="button"
                        onClick={() => setSourceFilter(src.key as SourceCategoryFilter)}
                        className={`px-2.5 py-1 rounded font-mono text-[11px] transition-colors ${
                          sourceFilter === src.key
                            ? 'bg-slate-900 text-white'
                            : 'bg-slate-100 text-slate-700 hover:bg-slate-200'
                        }`}
                      >
                        {src.label}
                      </button>
                    ))}
                    <span className="font-mono tabular-nums text-slate-500 ml-2">
                      Showing {filteredRecords.length} of {records.length}
                    </span>
                    <button
                      type="button"
                      onClick={() => triggerDownload('usernames')}
                      disabled={filteredRecords.filter((r) => Boolean(r.username)).length === 0}
                      className="ml-1 px-2.5 py-1 rounded text-[11px] font-medium text-indigo-700 bg-indigo-50 border border-indigo-200 hover:bg-indigo-100 disabled:opacity-40 transition-colors inline-flex items-center gap-1 whitespace-nowrap"
                      title="Download a .txt file with ONLY the filtered @usernames"
                    >
                      <AtSign className="w-3 h-3" />
                      Extract Usernames (.txt)
                    </button>
                  </div>
                </div>
              </div>

              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse">
                  <thead>
                    <tr className="border-b border-slate-200 bg-slate-50/70 text-[11px] font-semibold text-slate-500">
                      <th className="py-2.5 px-4 whitespace-nowrap">Username</th>
                      <th className="py-2.5 px-4">
                        <button
                          type="button"
                          onClick={() => {
                            if (sortField === 'user_id') setSortAsc(!sortAsc);
                            else {
                              setSortField('user_id');
                              setSortAsc(true);
                            }
                          }}
                          className="flex items-center gap-1 hover:text-slate-900 whitespace-nowrap"
                        >
                          User ID
                          <ArrowUpDown className="w-3 h-3" />
                        </button>
                      </th>
                      <th className="py-2.5 px-4 whitespace-nowrap">Display Name</th>
                      <th className="py-2.5 px-4 text-right">
                        <button
                          type="button"
                          onClick={() => {
                            if (sortField === 'messages') setSortAsc(!sortAsc);
                            else {
                              setSortField('messages');
                              setSortAsc(false);
                            }
                          }}
                          className="inline-flex items-center gap-1 hover:text-slate-900 whitespace-nowrap ml-auto"
                        >
                          Messages
                          <ArrowUpDown className="w-3 h-3" />
                        </button>
                      </th>
                      <th className="py-2.5 px-4">
                        <button
                          type="button"
                          onClick={() => {
                            if (sortField === 'last_message') setSortAsc(!sortAsc);
                            else {
                              setSortField('last_message');
                              setSortAsc(false);
                            }
                          }}
                          className="flex items-center gap-1 hover:text-slate-900 whitespace-nowrap"
                        >
                          Last Message (UTC)
                          <ArrowUpDown className="w-3 h-3" />
                        </button>
                      </th>
                      <th className="py-2.5 px-4 whitespace-nowrap">Activity</th>
                      <th className="py-2.5 px-4 whitespace-nowrap">Source</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 text-xs">
                    {filteredRecords.length === 0 ? (
                      <tr>
                        <td colSpan={7} className="py-12 px-6 text-center text-slate-500">
                          {records.length === 0 ? (
                            <div className="max-w-md mx-auto space-y-1.5">
                              <div className="font-semibold text-slate-800 text-sm">
                                No Community Data Loaded
                              </div>
                              <p className="text-xs text-slate-500">
                                Enter a public Telegram group link and your extraction password above, then click{' '}
                                <strong className="text-slate-700">Extract</strong> to populate member records.
                              </p>
                            </div>
                          ) : (
                            <div>
                              No members matched the active filter ({selectedFilter}).{' '}
                              <button
                                type="button"
                                onClick={() => {
                                  setSelectedFilter('all');
                                  setSourceFilter('all');
                                  setSearchQuery('');
                                }}
                                className="underline text-slate-900 font-medium ml-1"
                              >
                                Reset filters
                              </button>
                            </div>
                          )}
                        </td>
                      </tr>
                    ) : (
                      filteredRecords.map((rec) => {
                        const statusMeta = formatStatusLabel(rec.activity_status);
                        return (
                          <tr key={String(rec.user_id)} className="hover:bg-slate-50/80 transition-colors">
                            <td className="py-2.5 px-4 font-mono text-slate-900 whitespace-nowrap">
                              {rec.username ? (
                                rec.username
                              ) : (
                                <span className="text-slate-400">No username</span>
                              )}
                            </td>
                            <td className="py-2.5 px-4 font-mono tabular-nums text-slate-600 whitespace-nowrap">
                              {rec.user_id}
                            </td>
                            <td className="py-2.5 px-4 font-medium text-slate-900">
                              {rec.display_name}
                            </td>
                            <td className="py-2.5 px-4 text-right font-mono tabular-nums text-slate-900">
                              {rec.total_messages_observed}
                            </td>
                            <td className="py-2.5 px-4 font-mono tabular-nums text-slate-600 whitespace-nowrap">
                              {rec.last_observed_message_at ? (
                                <span>
                                  {rec.last_observed_message_at.slice(0, 16).replace('T', ' ')}{' '}
                                  <span className="text-slate-400">
                                    · {formatRelativeTime(rec.last_observed_message_at)}
                                  </span>
                                </span>
                              ) : (
                                <span className="text-slate-400">—</span>
                              )}
                            </td>
                            <td className={`py-2.5 px-4 ${statusMeta.colorClass} whitespace-nowrap`}>
                              {statusMeta.text}
                            </td>
                            <td className="py-2.5 px-4 text-slate-600 whitespace-nowrap">
                              {rec.source_method === 'directory_and_messages'
                                ? 'Directory & Messages'
                                : rec.source_method === 'messages_only'
                                ? 'Message History'
                                : 'Directory Only'}
                            </td>
                          </tr>
                        );
                      })
                    )}
                  </tbody>
                </table>
              </div>
            </section>
          </>
        )}

        {/* WORKSPACE 2: SAVED EXTRACTIONS (data/extractions.json) */}
        {activeSection === 'history' && (
          <section className="bg-white border border-slate-200 rounded-xl overflow-hidden">
            <div className="p-5 sm:p-6 border-b border-slate-200 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
              <div>
                <h2 className="text-base font-bold text-slate-900">
                  Saved Extractions
                </h2>
                <p className="text-xs text-slate-500 mt-0.5">
                  Previous community extractions stored in local <code className="font-mono">data/extractions.json</code>. Click any job to inspect or export its member list.
                </p>
              </div>
              <button
                type="button"
                onClick={fetchExtractionHistory}
                className="px-3 py-1.5 text-xs font-medium text-slate-700 bg-slate-100 hover:bg-slate-200 rounded-lg transition-colors flex items-center gap-1.5 self-start sm:self-auto whitespace-nowrap shrink-0"
              >
                <RefreshCw className="w-3.5 h-3.5" />
                Refresh List
              </button>
            </div>

            {extractionHistory.length === 0 ? (
              <div className="py-12 px-6 text-center text-slate-500 space-y-2">
                <Clock className="w-6 h-6 text-slate-400 mx-auto" />
                <div className="text-sm font-semibold text-slate-800">No Saved Extractions Yet</div>
                <p className="text-xs text-slate-500 max-w-md mx-auto">
                  Run an extraction in the Extractor tab to save community snapshots to{' '}
                  <code className="font-mono">data/extractions.json</code>.
                </p>
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse">
                  <thead>
                    <tr className="border-b border-slate-200 bg-slate-50/70 text-[11px] font-semibold text-slate-500">
                      <th className="py-2.5 px-4 whitespace-nowrap">Job ID</th>
                      <th className="py-2.5 px-4 whitespace-nowrap">Community</th>
                      <th className="py-2.5 px-4 whitespace-nowrap">Handle</th>
                      <th className="py-2.5 px-4 text-right whitespace-nowrap">Members</th>
                      <th className="py-2.5 px-4 text-right whitespace-nowrap">Messages Scanned</th>
                      <th className="py-2.5 px-4 whitespace-nowrap">Extracted (UTC)</th>
                      <th className="py-2.5 px-4 whitespace-nowrap">Status</th>
                      <th className="py-2.5 px-4 text-right whitespace-nowrap">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 text-xs">
                    {extractionHistory.map((item) => {
                      const isCurrent = metadata?.job_id === item.job_id;
                      return (
                        <tr
                          key={item.job_id}
                          className={`hover:bg-slate-50/80 transition-colors ${
                            isCurrent ? 'bg-slate-50/60' : ''
                          }`}
                        >
                          <td className="py-3 px-4 font-mono tabular-nums font-semibold text-slate-900">
                            #{item.job_id}
                          </td>
                          <td className="py-3 px-4 font-medium text-slate-900">
                            {item.group_name}
                          </td>
                          <td className="py-3 px-4 font-mono text-slate-600">{item.handle}</td>
                          <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-900">
                            {item.extracted_record_count}
                          </td>
                          <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-600">
                            {item.messages_scanned}
                          </td>
                          <td className="py-3 px-4 font-mono tabular-nums text-slate-600 whitespace-nowrap">
                            {item.extracted_at.slice(0, 19).replace('T', ' ')}
                          </td>
                          <td
                            className={`py-3 px-4 font-mono whitespace-nowrap ${formatJobStatusStyle(
                              item.job_status
                            )}`}
                          >
                            {item.job_status}
                          </td>
                          <td className="py-3 px-4 text-right whitespace-nowrap space-x-2">
                            <button
                              type="button"
                              onClick={() => handleLoadHistoricalJob(item.job_id)}
                              className="px-2.5 py-1 text-xs font-medium text-white bg-slate-900 hover:bg-slate-800 rounded transition-colors"
                            >
                              {isCurrent ? 'Viewing' : 'View'}
                            </button>
                            <button
                              type="button"
                              onClick={() => triggerDownload('usernames', item.job_id)}
                              className="px-2.5 py-1 text-xs font-medium text-indigo-700 bg-indigo-50 hover:bg-indigo-100 rounded transition-colors inline-flex items-center gap-1"
                              title="Download .txt file with ONLY @usernames for this job"
                            >
                              <AtSign className="w-3 h-3" />
                              Usernames
                            </button>
                            <button
                              type="button"
                              onClick={() => triggerDownload('csv', item.job_id)}
                              className="px-2.5 py-1 text-xs font-medium text-slate-700 bg-slate-100 hover:bg-slate-200 rounded transition-colors inline-flex items-center gap-1"
                            >
                              <Download className="w-3 h-3" />
                              CSV
                            </button>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        )}

        {/* WORKSPACE 3: BOT ACCESS MANAGEMENT */}
        {activeSection === 'bot' && (
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
            {/* Access Control Card */}
            <div className="lg:col-span-5 bg-white border border-slate-200 rounded-xl p-5 sm:p-6 space-y-5">
              <div>
                <h2 className="text-base font-bold text-slate-900">
                  Telegram Bot Access Control
                </h2>
                <p className="text-xs text-slate-500 mt-1">
                  Authorize Telegram <code className="font-mono">@usernames</code> to use the bot. Unauthorized users who run <code className="font-mono">/start</code> are prompted to contact <code className="font-mono">@Bman_Dev</code>.
                </p>
              </div>

              <form onSubmit={handleGrantUser} className="space-y-2.5">
                <label className="block text-xs font-semibold text-slate-700">
                  Authorize Telegram @Username
                </label>
                <div className="flex items-center gap-2">
                  <input
                    type="text"
                    value={grantUsernameInput}
                    onChange={(e) => setGrantUsernameInput(e.target.value)}
                    placeholder="@bmanfc"
                    className="flex-1 px-3 py-1.5 text-xs bg-white border border-slate-300 rounded-lg font-mono focus:outline-none focus:border-slate-900"
                  />
                  <select
                    value={grantRoleInput}
                    onChange={(e) => setGrantRoleInput(e.target.value as 'operator' | 'viewer')}
                    className="px-2.5 py-1.5 text-xs bg-white border border-slate-300 rounded-lg"
                  >
                    <option value="operator">Operator</option>
                    <option value="viewer">Viewer</option>
                  </select>
                  <button
                    type="submit"
                    className="px-3.5 py-1.5 text-xs font-semibold bg-slate-900 text-white rounded-lg hover:bg-slate-800 flex items-center gap-1.5 whitespace-nowrap shrink-0"
                  >
                    <UserPlus className="w-3.5 h-3.5" />
                    Grant
                  </button>
                </div>
              </form>

              <div className="space-y-2">
                <div className="text-xs font-semibold text-slate-700">
                  Authorized Users ({authorizedUsers.length + 1})
                </div>
                <div className="divide-y divide-slate-200 border border-slate-200 rounded-lg overflow-hidden bg-slate-50/40">
                  <div className="px-3 py-2 flex items-center justify-between text-xs bg-white">
                    <div className="flex items-center gap-2">
                      <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600 shrink-0" />
                      <span className="font-mono font-semibold text-slate-900">@Bman_Dev</span>
                      <span className="text-[11px] text-slate-500">Owner</span>
                    </div>
                    <span className="text-[11px] font-mono text-emerald-700">Primary Owner</span>
                  </div>
                  {authorizedUsers.map((u) => (
                    <div
                      key={u.username_lower}
                      className="px-3 py-2 flex items-center justify-between text-xs bg-white"
                    >
                      <div className="flex items-center gap-2">
                        <span className="font-mono font-semibold text-slate-900">{u.username}</span>
                        <span className="text-[11px] text-slate-500">{u.role}</span>
                      </div>
                      <button
                        type="button"
                        onClick={() => handleRevokeUser(u.username)}
                        className="text-xs text-rose-600 hover:text-rose-800 font-medium inline-flex items-center gap-1"
                      >
                        <Trash2 className="w-3 h-3" />
                        Revoke
                      </button>
                    </div>
                  ))}
                </div>
              </div>

              {/* Caller Switcher for Testing Bot Access */}
              <div className="p-3.5 bg-slate-50 border border-slate-200 rounded-lg space-y-2.5">
                <div className="flex items-center justify-between text-xs">
                  <span className="font-semibold text-slate-800">Test Bot Caller Identity</span>
                  <span className="font-mono text-slate-500">{callerUsername}</span>
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {[
                    { handle: '@Bman_Dev', label: '@Bman_Dev (Owner)', isOwner: true },
                    { handle: '@bmanfc', label: '@bmanfc', isOwner: false },
                    { handle: '@guest_user', label: '@guest_user', isOwner: false },
                  ].map((preset) => (
                    <button
                      key={preset.handle}
                      type="button"
                      onClick={() => {
                        setCallerUsername(preset.handle);
                        setOwnerAuthorized(preset.isOwner);
                      }}
                      className={`px-2.5 py-1 text-xs font-mono rounded transition-colors ${
                        callerUsername.toLowerCase() === preset.handle.toLowerCase()
                          ? 'bg-slate-900 text-white'
                          : 'bg-white border border-slate-200 text-slate-700 hover:bg-slate-100'
                      }`}
                    >
                      {preset.label}
                    </button>
                  ))}
                </div>
              </div>
            </div>

            {/* Interactive Bot Command Console */}
            <div className="lg:col-span-7 bg-white border border-slate-200 rounded-xl flex flex-col h-[540px]">
              <div className="px-5 py-3.5 border-b border-slate-200 flex items-center justify-between">
                <div>
                  <div className="text-sm font-bold text-slate-900">@TelePulseAnalyticsBot</div>
                  <div className="text-[11px] text-slate-500">
                    Owner: @Bman_Dev · Commands: /start, /grant, /users, /stats, /active 5h, /inactive 7d
                  </div>
                </div>
              </div>

              <div className="flex-1 overflow-y-auto p-5 space-y-3.5 bg-slate-50/50">
                {botMessages.map((m) => (
                  <div
                    key={m.id}
                    className={`flex flex-col ${m.sender === 'user' ? 'items-end' : 'items-start'}`}
                  >
                    <div
                      className={`max-w-[85%] rounded-xl px-4 py-2.5 text-xs whitespace-pre-wrap leading-relaxed ${
                        m.sender === 'user'
                          ? 'bg-slate-900 text-white font-mono'
                          : 'bg-white border border-slate-200 text-slate-800'
                      }`}
                    >
                      {m.text}
                    </div>
                    <span className="text-[10px] text-slate-400 mt-1 font-mono tabular-nums">
                      {m.sender === 'user' ? m.callerLabel || callerUsername : 'Bot'} · {m.timestamp}
                    </span>

                    {m.sender === 'bot' && m.inlineButtons && m.inlineButtons.length > 0 && (
                      <div className="flex flex-wrap gap-1.5 mt-2">
                        {m.inlineButtons.map((btn, idx) =>
                          btn.url ? (
                            <a
                              key={`${btn.label}-${idx}`}
                              href={btn.url}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="px-3 py-1.5 text-[11px] font-semibold bg-slate-900 text-white rounded-md hover:bg-slate-800 transition-colors"
                            >
                              {btn.label}
                            </a>
                          ) : (
                            <button
                              key={`${btn.command}-${idx}`}
                              type="button"
                              onClick={() => sendBotCommand(btn.command)}
                              className="px-2.5 py-1 text-[11px] font-medium bg-white border border-slate-300 text-slate-700 rounded-md hover:bg-slate-100 transition-colors"
                            >
                              {btn.label}
                            </button>
                          )
                        )}
                      </div>
                    )}
                  </div>
                ))}
              </div>

              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  sendBotCommand(botInput);
                }}
                className="p-3 border-t border-slate-200 flex items-center gap-2 bg-white rounded-b-xl"
              >
                <input
                  type="text"
                  value={botInput}
                  onChange={(e) => setBotInput(e.target.value)}
                  placeholder="Type a bot command (/start, /grant @bmanfc, /users, /stats)..."
                  className="flex-1 px-3.5 py-2 text-xs bg-slate-50 border border-slate-200 rounded-lg focus:outline-none focus:bg-white focus:border-slate-400 font-mono"
                />
                <button
                  type="submit"
                  className="px-4 py-2 text-xs font-medium text-white bg-slate-900 hover:bg-slate-800 rounded-lg transition-colors flex items-center gap-1.5 whitespace-nowrap shrink-0"
                >
                  <Send className="w-3.5 h-3.5" />
                  Send
                </button>
              </form>
            </div>
          </div>
        )}
      </main>
    </div>
  );
}
