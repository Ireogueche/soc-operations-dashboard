import { useEffect, useState } from 'react'
import './App.css'

const API_URL = 'http://127.0.0.1:8000'

type Incident = {
  id: number
  title: string
  severity: string
  status: string
  source_ip: string
  event_id: number
  created_at: string
}

type SecurityEvent = {
  id: number
  source: string
  event_type: string
  source_ip: string
  severity: string
  description: string
  created_at: string
}

type ReportSummary = {
  generated_at: string
  window_hours: number
  events_total: number
  events_by_severity: Record<string, number>
  events_by_type: { event_type: string; count: number }[]
  incidents_total: number
  incidents_by_status: Record<string, number>
  incidents_by_severity: Record<string, number>
  top_source_ips: { source_ip: string; count: number }[]
}

type BuiltReport = {
  title: string
  analyst: string
  notes: string
  generated_at: string
  window_hours: number
  filters: { min_severity: string; event_type: string; source_ip: string }
  include_sections: string[]
  events_total: number
  events_by_type: { event_type: string; count: number }[]
  top_source_ips: { source_ip: string; count: number }[]
  events: SecurityEvent[]
}

type IntelAssessment = { confidence: string; finding: string; basis: string }
type IntelNode = { id: string; label: string; type: string; weight: number }
type IntelEdge = { source: string; target: string; weight: number }
type IntelReport = {
  generated_at: string
  window_hours: number
  classification: string
  events_total: number
  kill_chain: { stage: string; count: number; pct: number }[]
  attack_tactics: { id: string; name: string; count: number; pct: number }[]
  temporal_pattern: { grid: number[][]; max: number; labels: string[] }
  anomalies: { event_type: string; count: number; peak_hour: number; peak: number; mean: number; z_score: number; flag: string }[]
  source_reliability: { grade: string; description: string; count: number; sources: string[] }[]
  entity_graph: { nodes: IntelNode[]; edges: IntelEdge[] }
  assessments: IntelAssessment[]
}

type Asset = {
  id: number
  hostname: string
  ip_address: string
  os: string
  role: string
  criticality: string
  owner: string
  status: string
  last_seen: string
  created_at: string
}

type CaseRecord = {
  id: number
  case_number: string
  title: string
  summary: string
  severity: string
  priority: string
  status: string
  assignee: string
  incident_id: number | null
  created_at: string
  updated_at: string
}

type CaseEvidence = {
  id: number
  case_id: number
  kind: string
  content: string
  author: string
  created_at: string
}

type AuditRecord = {
  id: number
  timestamp: string
  actor: string
  role: string
  action: string
  target: string
  detail: string
  prev_hash: string
  hash: string
}

type Indicator = {
  id: number
  kind: string
  value: string
  source: string
  confidence: string
  ttl_hours: number
  note: string
  created_at: string
  expires_at: string | null
}

type IndicatorStats = {
  total_indicators: number
  active_indicators: number
  by_kind: Record<string, number>
  by_confidence: Record<string, number>
  events_window: number
  events_matched: number
  match_rate_pct: number
  top_bad_ips: { ip: string; count: number }[]
}

function formatTime(value: string) {
  return new Date(value).toLocaleTimeString([], {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit'
  })
}


function App() {
  const [incidents, setIncidents] = useState<Incident[]>([])
  const [events, setEvents] = useState<SecurityEvent[]>([])
  const [apiConnected, setApiConnected] = useState(false)
  const [selectedIncident, setSelectedIncident] = useState<Incident | null>(null)
  const [activeNav, setActiveNav] = useState('Overview')
  const [notificationsOpen, setNotificationsOpen] = useState(false)
  const [simulationBusy, setSimulationBusy] = useState(false)
  const [simulationMessage, setSimulationMessage] = useState('')
  const [customEventType, setCustomEventType] = useState('suspicious_login')
  const [customSourceIp, setCustomSourceIp] = useState('198.51.100.42')
  const [customDescription, setCustomDescription] = useState('Simulated suspicious login activity')


  const [reportSummary, setReportSummary] = useState<ReportSummary | null>(null)
  const [reportWindow, setReportWindow] = useState(24)
  const [reportForm, setReportForm] = useState({
    title: 'AEGIS Daily Security Report',
    analyst: 'Security Analyst',
    min_severity: 'LOW',
    event_type: '',
    source_ip: '',
    notes: '',
    include_sections: ['summary', 'by_type', 'top_ips', 'events'] as string[],
  })
  const [builtReport, setBuiltReport] = useState<BuiltReport | null>(null)
  const [reportBusy, setReportBusy] = useState(false)
  const [reportMessage, setReportMessage] = useState('')
  const [intelReport, setIntelReport] = useState<IntelReport | null>(null)
  const [intelWindow, setIntelWindow] = useState(168)
  const [caseNotes, setCaseNotes] = useState(() => localStorage.getItem('aegis-case-notes') || '')
  const [caseSaved, setCaseSaved] = useState('')
  const [assets, setAssets] = useState<Asset[]>([])
  const [assetForm, setAssetForm] = useState({
    hostname: '', ip_address: '', os: '', role: 'workstation',
    criticality: 'MEDIUM', owner: '',
  })
  const [assetMessage, setAssetMessage] = useState('')
  const [cases, setCases] = useState<CaseRecord[]>([])
  const [selectedCase, setSelectedCase] = useState<CaseRecord | null>(null)
  const [caseEvidence, setCaseEvidence] = useState<CaseEvidence[]>([])
  const [caseMessage, setCaseMessage] = useState('')
  const [authUser, setAuthUser] = useState<{ username: string; role: string; display: string } | null>(null)
  const [authToken, setAuthToken] = useState<string>(() => localStorage.getItem('aegis-token') || '')
  const [loginForm, setLoginForm] = useState({ username: 'analyst', password: 'analyst' })
  const [loginError, setLoginError] = useState('')
  const [auditRows, setAuditRows] = useState<AuditRecord[]>([])
  const [auditFilter, setAuditFilter] = useState('')
  const [auditVerify, setAuditVerify] = useState<{ valid: boolean; rows?: number; head?: string; broken_at?: number } | null>(null)
  const [auditMessage, setAuditMessage] = useState('')
  const [indicators, setIndicators] = useState<Indicator[]>([])
  const [indicatorStats, setIndicatorStats] = useState<IndicatorStats | null>(null)
  const [indicatorMessage, setIndicatorMessage] = useState('')
  const [indicatorForm, setIndicatorForm] = useState({
    kind: 'ip', value: '', source: 'manual', confidence: 'HIGH', ttl_hours: 168, note: '',
  })
  const [evidenceForm, setEvidenceForm] = useState({ kind: 'note', content: '', author: 'Security Analyst' })
  const [caseForm, setCaseForm] = useState({
    title: '', summary: '', severity: 'MEDIUM', priority: 'P2',
    assignee: 'Security Analyst', incident_id: '' as string,
  })

  const openIncidents = incidents.filter(
    incident => incident.status.toUpperCase() === 'OPEN'
  )

  const activeThreats = openIncidents.filter(
    incident => ['HIGH', 'CRITICAL'].includes(incident.severity.toUpperCase())
  )

  const [now, setNow] = useState(0)

  useEffect(() => {
    const initialClock = window.setTimeout(() => setNow(Date.now()), 0)
    const clockInterval = window.setInterval(() => setNow(Date.now()), 60000)
    return () => {
      window.clearTimeout(initialClock)
      window.clearInterval(clockInterval)
    }
  }, [])

  const recentEvents = events.filter(event => {
    const age = now - new Date(event.created_at).getTime()
    return age >= 0 && age < 24 * 60 * 60 * 1000
  })

  const hourlyCounts = Array(24).fill(0)
  recentEvents.forEach(event => {
    const age = now - new Date(event.created_at).getTime()
    const bucket = 23 - Math.floor(age / (60 * 60 * 1000))
    if (bucket >= 0 && bucket < 24) hourlyCounts[bucket]++
  })

  const severityCounts = {
    high: recentEvents.filter(event =>
      ['HIGH', 'CRITICAL'].includes(event.severity.toUpperCase())
    ).length,
    medium: recentEvents.filter(event =>
      event.severity.toUpperCase() === 'MEDIUM'
    ).length,
    low: recentEvents.filter(event =>
      event.severity.toUpperCase() === 'LOW'
    ).length
  }

  const maximumHourlyCount = Math.max(1, ...hourlyCounts)
  const bars = hourlyCounts.map(count =>
    count === 0 ? 4 : Math.max(8, (count / maximumHourlyCount) * 100)
  )

  const eventCategoryCounts = recentEvents.reduce(
    (counts, event) => {
      const type = event.event_type.toLowerCase()

      if (type.includes('network')) counts.Network++
      else if (type.includes('malware') || type.includes('endpoint')) counts.Endpoint++
      else if (
        type.includes('identity') ||
        type.includes('privilege') ||
        type.includes('unauthorised') ||
        type.includes('unauthorized') ||
        type.includes('authentication') ||
        type.includes('brute_force')
      ) counts.Identity++
      else counts.Other++

      return counts
    },
    { Network: 0, Endpoint: 0, Identity: 0, Other: 0 }
  )

  const badIps = new Set(
    indicators.filter(i => i.kind === 'ip').map(i => i.value)
  )

  const criticalAssets = assets.filter(a => a.criticality === 'CRITICAL').length
  const activeAssets = assets.filter(a => a.status === 'ACTIVE').length

  const metrics = [
    { label: 'ACTIVE THREATS', value: String(activeThreats.length), detail: 'Open HIGH/CRITICAL incidents', icon: '⌁', status: activeThreats.length > 0 ? 'warning' : 'normal' },
    { label: 'OPEN INCIDENTS', value: String(openIncidents.length), detail: 'Currently open', icon: '◈', status: 'normal' },
    { label: 'ASSETS MONITORED', value: String(assets.length), detail: assets.length === 0 ? 'No assets registered' : `${activeAssets} active · ${criticalAssets} critical`, icon: '▦', status: criticalAssets > 0 ? 'warning' : 'normal' },
    { label: 'THREAT DETECTIONS', value: String(events.length), detail: 'Events received by backend', icon: '⌘', status: 'normal' },
  ]



  async function submitSimulation(payload: {
    event_type: string
    source_ip: string
    severity: string
    description: string
  }) {
    if (simulationBusy) return

    setSimulationBusy(true)
    setSimulationMessage('Submitting simulated event...')

    try {
      const response = await fetch(`${API_URL}/api/events`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          source: 'AEGIS-Simulation-Console',
          ...payload
        })
      })

      if (!response.ok) {
        throw new Error(`Event submission failed: HTTP ${response.status}`)
      }

      const result = await response.json()

      const [incidentResponse, eventResponse] = await Promise.all([
        fetch(`${API_URL}/api/incidents`),
        fetch(`${API_URL}/api/events`)
      ])

      if (!incidentResponse.ok || !eventResponse.ok) {
        throw new Error('Event submitted, but dashboard refresh failed.')
      }

      setIncidents(await incidentResponse.json())
      setEvents(await eventResponse.json())

      setSimulationMessage(
        result.incident_created
          ? `Event received. Incident #${result.incident.id} created successfully.`
          : `Event received successfully. No incident was triggered by the current rules.`
      )
    } catch (error) {
      setSimulationMessage(
        error instanceof Error ? error.message : 'Simulation failed.'
      )
    } finally {
      setSimulationBusy(false)
    }
  }

  async function updateIncidentStatus(status: 'ACKNOWLEDGED' | 'RESOLVED') {
    if (!selectedIncident) return

    try {
      const response = await fetch(
        `${API_URL}/api/incidents/${selectedIncident.id}/status`,
        {
          method: 'PATCH',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ status })
        }
      )

      if (!response.ok) {
        const error = await response.json()
        throw new Error(error.detail || 'Incident update failed')
      }

      const updatedIncident = await response.json()

      setIncidents(current =>
        current.map(incident =>
          incident.id === updatedIncident.id ? updatedIncident : incident
        )
      )

      setSelectedIncident(updatedIncident)
      setSimulationMessage(
        `Incident INC-${String(updatedIncident.id).padStart(4, '0')} updated to ${updatedIncident.status}.`
      )
    } catch (error) {
      setSimulationMessage(
        error instanceof Error ? error.message : 'Incident update failed.'
      )
    }
  }

  useEffect(() => {
    let active = true

    async function loadBackendData() {
      try {
        const [incidentResponse, eventResponse] = await Promise.all([
          fetch(`${API_URL}/api/incidents`),
          fetch(`${API_URL}/api/events`)
        ])

        if (!incidentResponse.ok || !eventResponse.ok) {
          throw new Error('Backend request failed')
        }

        const incidentData = await incidentResponse.json()
        const eventData = await eventResponse.json()

        if (active) {
          setIncidents(incidentData)
          setEvents(eventData)
          setApiConnected(true)
        }
      } catch (error) {
        if (active) setApiConnected(false)
        console.error('AEGIS backend connection failed:', error)
      }
    }

    loadBackendData()
    const interval = window.setInterval(loadBackendData, 10000)

    return () => {
      active = false
      window.clearInterval(interval)
    }
  }, [])

  useEffect(() => {
    let active = true
    async function loadReport() {
      try {
        const response = await fetch(`${API_URL}/api/reports/summary?window_hours=${reportWindow}`)
        if (!response.ok) throw new Error(`Report fetch failed: HTTP ${response.status}`)
        const data = await response.json()
        if (active) setReportSummary(data)
      } catch (error) {
        console.error('AEGIS report fetch failed:', error)
      }
    }
    loadReport()
    const interval = window.setInterval(loadReport, 30000)
    return () => { active = false; window.clearInterval(interval) }
  }, [reportWindow])

  useEffect(() => {
    let active = true
    async function loadIntel() {
      try {
        const res = await fetch(`${API_URL}/api/analytics/intel?window_hours=${intelWindow}`)
        if (!res.ok) throw new Error(`Intel fetch failed: HTTP ${res.status}`)
        const data: IntelReport = await res.json()
        if (active) setIntelReport(data)
      } catch (error) {
        console.error('AEGIS intel fetch failed:', error)
      }
    }
    loadIntel()
    const interval = window.setInterval(loadIntel, 60000)
    return () => { active = false; window.clearInterval(interval) }
  }, [intelWindow])

  async function loadAssets() {
    try {
      const res = await fetch(`${API_URL}/api/assets`)
      if (!res.ok) throw new Error(`Asset fetch failed: HTTP ${res.status}`)
      setAssets(await res.json())
    } catch (error) {
      console.error('AEGIS asset fetch failed:', error)
    }
  }

  async function seedAssets() {
    setAssetMessage('Seeding demo inventory...')
    try {
      const res = await fetch(`${API_URL}/api/assets/seed`, { method: 'POST' })
      if (!res.ok) throw new Error(`Seed failed: HTTP ${res.status}`)
      const result = await res.json()
      setAssetMessage(result.message)
      await loadAssets()
    } catch (error) {
      setAssetMessage(error instanceof Error ? error.message : 'Seed failed.')
    }
  }

  async function createAsset() {
    if (!assetForm.hostname.trim() || !assetForm.ip_address.trim()) return
    setAssetMessage('Registering asset...')
    try {
      const res = await fetch(`${API_URL}/api/assets`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          ...assetForm,
          os: assetForm.os || 'Unknown',
          owner: assetForm.owner || 'Unassigned',
        }),
      })
      if (!res.ok) {
        const err = await res.json()
        throw new Error(err.detail || `Create failed: HTTP ${res.status}`)
      }
      setAssetMessage(`Asset ${assetForm.hostname} registered.`)
      setAssetForm({ hostname: '', ip_address: '', os: '', role: 'workstation', criticality: 'MEDIUM', owner: '' })
      await loadAssets()
    } catch (error) {
      setAssetMessage(error instanceof Error ? error.message : 'Create failed.')
    }
  }

  async function patchAsset(id: number, patch: Record<string, string>) {
    try {
      const res = await fetch(`${API_URL}/api/assets/${id}`, {
        method: 'PATCH',
        headers: authHeaders,
        body: JSON.stringify(patch),
      })
      if (!res.ok) throw new Error(`Update failed: HTTP ${res.status}`)
      await loadAssets()
    } catch (error) {
      setAssetMessage(error instanceof Error ? error.message : 'Update failed.')
    }
  }

  async function deleteAsset(id: number, hostname: string) {
    if (!window.confirm(`Delete asset ${hostname}?`)) return
    try {
      const res = await fetch(`${API_URL}/api/assets/${id}`, { method: 'DELETE', headers: authHeaders })
      if (!res.ok) throw new Error(`Delete failed: HTTP ${res.status}`)
      setAssetMessage(`Asset ${hostname} deleted.`)
      await loadAssets()
    } catch (error) {
      setAssetMessage(error instanceof Error ? error.message : 'Delete failed.')
    }
  }

  useEffect(() => {
    const initialLoad = window.setTimeout(() => { void loadAssets() }, 0)
    const interval = window.setInterval(() => { void loadAssets() }, 60000)
    return () => {
      window.clearTimeout(initialLoad)
      window.clearInterval(interval)
    }
  }, [])

  async function loadCases() {
    try {
      const res = await fetch(`${API_URL}/api/cases`)
      if (!res.ok) throw new Error(`Case fetch failed: HTTP ${res.status}`)
      setCases(await res.json())
    } catch (error) {
      console.error('AEGIS case fetch failed:', error)
    }
  }

  async function loadCaseEvidence(caseId: number) {
    try {
      const res = await fetch(`${API_URL}/api/cases/${caseId}/evidence`)
      if (!res.ok) throw new Error(`Evidence fetch failed: HTTP ${res.status}`)
      setCaseEvidence(await res.json())
    } catch (error) {
      console.error('AEGIS evidence fetch failed:', error)
    }
  }

  const authHeaders: Record<string, string> = authToken
    ? { Authorization: `Bearer ${authToken}`, 'Content-Type': 'application/json' }
    : { 'Content-Type': 'application/json' }

  const canWrite = authUser ? ['analyst', 'lead'].includes(authUser.role) : false
  const isLead = authUser?.role === 'lead'

  async function login() {
    setLoginError('')
    try {
      const res = await fetch(`${API_URL}/api/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(loginForm),
      })
      if (!res.ok) {
        const err = await res.json().catch(() => ({}))
        throw new Error(err.detail || `Login failed: HTTP ${res.status}`)
      }
      const data = await res.json()
      setAuthToken(data.token)
      setAuthUser({ username: loginForm.username, role: data.role, display: data.display })
      localStorage.setItem('aegis-token', data.token)
    } catch (error) {
      setLoginError(error instanceof Error ? error.message : 'Login failed.')
    }
  }

  async function logout() {
    try {
      await fetch(`${API_URL}/api/auth/logout`, { method: 'POST', headers: authHeaders })
    } catch { /* best effort */ }
    setAuthToken('')
    setAuthUser(null)
    localStorage.removeItem('aegis-token')
  }

  useEffect(() => {
    if (!authToken) return
    fetch(`${API_URL}/api/auth/me`, { headers: authHeaders })
      .then(res => res.ok ? res.json() : Promise.reject())
      .then(data => setAuthUser({ username: data.username, role: data.role, display: data.display }))
      .catch(() => {
        setAuthToken('')
        localStorage.removeItem('aegis-token')
      })
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  async function loadAudit() {
    if (!authUser) return
    try {
      const res = await fetch(`${API_URL}/api/audit?limit=100&action=${encodeURIComponent(auditFilter)}`, {
        headers: authHeaders,
      })
      if (!res.ok) throw new Error(`Audit fetch failed: HTTP ${res.status}`)
      setAuditRows(await res.json())
    } catch (error) {
      setAuditMessage(error instanceof Error ? error.message : 'Audit fetch failed.')
    }
  }

  async function verifyAudit() {
    setAuditMessage('Verifying hash chain...')
    try {
      const res = await fetch(`${API_URL}/api/audit/verify`)
      if (!res.ok) throw new Error(`Verify failed: HTTP ${res.status}`)
      const data = await res.json()
      setAuditVerify(data)
      setAuditMessage(data.valid
        ? `Chain valid across ${data.rows} row(s). Head: ${String(data.head).slice(0, 16)}...`
        : `Chain BROKEN at row ${data.broken_at}.`)
    } catch (error) {
      setAuditMessage(error instanceof Error ? error.message : 'Verify failed.')
    }
  }

  useEffect(() => {
    if (!authUser) {
      const reset = window.setTimeout(() => setAuditRows([]), 0)
      return () => window.clearTimeout(reset)
    }

    const initialLoad = window.setTimeout(() => { void loadAudit() }, 0)
    const interval = window.setInterval(() => { void loadAudit() }, 30000)
    return () => {
      window.clearTimeout(initialLoad)
      window.clearInterval(interval)
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [authUser, auditFilter])

  async function loadIndicators() {
    try {
      const [listRes, statsRes] = await Promise.all([
        fetch(`${API_URL}/api/indicators`),
        fetch(`${API_URL}/api/indicators/stats`),
      ])
      if (listRes.ok) setIndicators(await listRes.json())
      if (statsRes.ok) setIndicatorStats(await statsRes.json())
    } catch (error) {
      console.error('AEGIS indicator fetch failed:', error)
    }
  }

  async function seedIndicators() {
    setIndicatorMessage('Loading demo IOC feed...')
    try {
      const res = await fetch(`${API_URL}/api/indicators/seed`, { method: 'POST' })
      if (!res.ok) throw new Error(`Seed failed: HTTP ${res.status}`)
      const data = await res.json()
      setIndicatorMessage(data.message)
      await loadIndicators()
    } catch (error) {
      setIndicatorMessage(error instanceof Error ? error.message : 'Seed failed.')
    }
  }

  async function createIndicator() {
    if (!indicatorForm.value.trim()) return
    setIndicatorMessage('Adding indicator...')
    try {
      const res = await fetch(`${API_URL}/api/indicators`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({ ...indicatorForm, ttl_hours: Number(indicatorForm.ttl_hours) }),
      })
      if (!res.ok) {
        const err = await res.json().catch(() => ({}))
        throw new Error(err.detail || `Create failed: HTTP ${res.status}`)
      }
      setIndicatorMessage(`Added ${indicatorForm.kind}:${indicatorForm.value}`)
      setIndicatorForm({ kind: 'ip', value: '', source: 'manual', confidence: 'HIGH', ttl_hours: 168, note: '' })
      await loadIndicators()
    } catch (error) {
      setIndicatorMessage(error instanceof Error ? error.message : 'Create failed.')
    }
  }

  async function deleteIndicator(id: number, label: string) {
    if (!window.confirm(`Delete indicator ${label}?`)) return
    try {
      const res = await fetch(`${API_URL}/api/indicators/${id}`, { method: 'DELETE', headers: authHeaders })
      if (!res.ok) throw new Error(`Delete failed: HTTP ${res.status}`)
      setIndicatorMessage(`Deleted ${label}`)
      await loadIndicators()
    } catch (error) {
      setIndicatorMessage(error instanceof Error ? error.message : 'Delete failed.')
    }
  }

  useEffect(() => {
    const initialLoad = window.setTimeout(() => { void loadIndicators() }, 0)
    const interval = window.setInterval(() => { void loadIndicators() }, 60000)
    return () => {
      window.clearTimeout(initialLoad)
      window.clearInterval(interval)
    }
  }, [])

  async function openCaseRecord(caseRecord: CaseRecord) {
    setSelectedCase(caseRecord)
    await loadCaseEvidence(caseRecord.id)
  }

  async function createCase() {
    if (!caseForm.title.trim()) return
    setCaseMessage('Opening case...')
    try {
      const res = await fetch(`${API_URL}/api/cases`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({
          title: caseForm.title,
          summary: caseForm.summary,
          severity: caseForm.severity,
          priority: caseForm.priority,
          assignee: caseForm.assignee || 'Unassigned',
          incident_id: caseForm.incident_id ? Number(caseForm.incident_id) : null,
        }),
      })
      if (!res.ok) {
        const err = await res.json()
        throw new Error(err.detail || `Create failed: HTTP ${res.status}`)
      }
      const created: CaseRecord = await res.json()
      setCaseMessage(`Opened ${created.case_number}.`)
      setCaseForm({ title: '', summary: '', severity: 'MEDIUM', priority: 'P2', assignee: 'Security Analyst', incident_id: '' })
      await loadCases()
      await openCaseRecord(created)
    } catch (error) {
      setCaseMessage(error instanceof Error ? error.message : 'Create failed.')
    }
  }

  async function promoteIncidentToCase(incident: Incident) {
    setCaseForm({
      title: incident.title,
      summary: `Promoted from INC-${String(incident.id).padStart(4, '0')} (${incident.source_ip}).`,
      severity: incident.severity.toUpperCase(),
      priority: ['CRITICAL', 'HIGH'].includes(incident.severity.toUpperCase()) ? 'P1' : 'P2',
      assignee: 'Security Analyst',
      incident_id: String(incident.id),
    })
    setCaseMessage(`Pre-filled from INC-${String(incident.id).padStart(4, '0')}. Review and click OPEN CASE.`)
    document.getElementById('case-management')?.scrollIntoView({ behavior: 'smooth' })
  }

  async function patchCase(id: number, patch: Record<string, string>) {
    try {
      const res = await fetch(`${API_URL}/api/cases/${id}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(patch),
      })
      if (!res.ok) throw new Error(`Update failed: HTTP ${res.status}`)
      const updated: CaseRecord = await res.json()
      setCases(current => current.map(c => c.id === updated.id ? updated : c))
      if (selectedCase?.id === updated.id) {
        setSelectedCase(updated)
        await loadCaseEvidence(updated.id)
      }
    } catch (error) {
      setCaseMessage(error instanceof Error ? error.message : 'Update failed.')
    }
  }

  async function addEvidence() {
    if (!selectedCase || !evidenceForm.content.trim()) return
    try {
      const res = await fetch(`${API_URL}/api/cases/${selectedCase.id}/evidence`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify(evidenceForm),
      })
      if (!res.ok) throw new Error(`Evidence add failed: HTTP ${res.status}`)
      setEvidenceForm({ kind: 'note', content: '', author: evidenceForm.author })
      await loadCaseEvidence(selectedCase.id)
      await loadCases()
    } catch (error) {
      setCaseMessage(error instanceof Error ? error.message : 'Evidence add failed.')
    }
  }

  useEffect(() => {
    const initialLoad = window.setTimeout(() => { void loadCases() }, 0)
    const interval = window.setInterval(() => { void loadCases() }, 60000)
    return () => {
      window.clearTimeout(initialLoad)
      window.clearInterval(interval)
    }
  }, [])

  function toggleReportSection(section: string) {
    setReportForm(current => ({
      ...current,
      include_sections: current.include_sections.includes(section)
        ? current.include_sections.filter(item => item !== section)
        : [...current.include_sections, section],
    }))
  }

  async function buildReport() {
    if (reportBusy) return
    setReportBusy(true)
    setReportMessage('Generating report...')
    try {
      const response = await fetch(`${API_URL}/api/reports/build`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ...reportForm, window_hours: reportWindow }),
      })
      if (!response.ok) throw new Error(`Report build failed: HTTP ${response.status}`)
      const data: BuiltReport = await response.json()
      setBuiltReport(data)
      setReportMessage(`Report generated: ${data.events_total} event(s) matched.`)
    } catch (error) {
      setReportMessage(error instanceof Error ? error.message : 'Report build failed.')
    } finally {
      setReportBusy(false)
    }
  }

  const exportUrl =
    `${API_URL}/api/reports/export.csv?window_hours=${reportWindow}` +
    `&min_severity=${encodeURIComponent(reportForm.min_severity)}` +
    `&event_type=${encodeURIComponent(reportForm.event_type)}` +
    `&source_ip=${encodeURIComponent(reportForm.source_ip)}` +
    `&title=${encodeURIComponent(reportForm.title)}` +
    `&analyst=${encodeURIComponent(reportForm.analyst)}` +
    `&notes=${encodeURIComponent(reportForm.notes)}`

  function saveCaseNotes() {
    localStorage.setItem('aegis-case-notes', caseNotes)
    setCaseSaved(`Notes saved locally at ${new Date().toLocaleTimeString()}`)
    window.setTimeout(() => setCaseSaved(''), 3000)
  }

  const graphPositions = new Map<string, { x: number; y: number }>()
  if (intelReport) {
    const nodes = intelReport.entity_graph.nodes
    nodes.forEach((node, i) => {
      const angle = (2 * Math.PI * i) / Math.max(nodes.length, 1) - Math.PI / 2
      graphPositions.set(node.id, {
        x: 300 + 150 * Math.cos(angle),
        y: 230 + 150 * Math.sin(angle),
      })
    })
  }

  return (
    <main className="dashboard">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-mark">A</div>
          <div><strong>AEGIS</strong><span>SECURITY OPERATIONS</span></div>
        </div>

        <div className="side-label">WORKSPACE</div>
        <nav>
          <a className={`nav-item ${activeNav === 'Overview' ? 'active' : ''}`} href="#overview" onClick={() => setActiveNav('Overview')}><span>◫</span> Overview <i>●</i></a>
          <a className={`nav-item ${activeNav === 'Incidents' ? 'active' : ''}`} href="#incidents" onClick={() => setActiveNav('Incidents')}><span>◈</span> Incidents <small>{openIncidents.length}</small></a>
          <a className={`nav-item ${activeNav === 'Cases' ? 'active' : ''}`} href="#case-management" onClick={() => setActiveNav('Cases')}><span>▣</span> Cases <small>{cases.length}</small></a>
          <a className={`nav-item ${activeNav === 'Threat Intelligence' ? 'active' : ''}`} href="#intelligence" onClick={() => setActiveNav('Threat Intelligence')}><span>⌁</span> Threat Intelligence</a>
          <a className={`nav-item ${activeNav === 'Event Monitoring' ? 'active' : ''}`} href="#events" onClick={() => setActiveNav('Event Monitoring')}><span>≋</span> Event Monitoring</a>
          <a className={`nav-item ${activeNav === 'Assets' ? 'active' : ''}`} href="#asset-inventory" onClick={() => setActiveNav('Assets')}><span>▦</span> Assets <small>{assets.length}</small></a>
          <a className={`nav-item ${activeNav === 'Analytics' ? 'active' : ''}`} href="#analytics" onClick={() => setActiveNav('Analytics')}><span>◷</span> Analytics</a>
          <a className={`nav-item ${activeNav === 'Intel Analytics' ? 'active' : ''}`} href="#intel-analytics" onClick={() => setActiveNav('Intel Analytics')}><span>◉</span> Intel Analytics</a>
          <a className={`nav-item ${activeNav === 'Reports' ? 'active' : ''}`} href="#reports" onClick={() => setActiveNav('Reports')}><span>▤</span> Reports</a>
        </nav>

        <div className="side-bottom">
          <div className="system-card">
            <div className="live-dot" /> SYSTEM STATUS
            <strong>{apiConnected ? 'Backend connected' : 'Backend disconnected'}</strong>
            <span>Last check: just now</span>
          </div>
          <a className={`nav-item ${activeNav === 'Settings' ? 'active' : ''}`} href="#settings" onClick={() => setActiveNav('Settings')}><span>⚙</span> Settings</a>
          <a className={`nav-item ${activeNav === 'IOC Feeds' ? 'active' : ''}`} href="#ioc-feeds" onClick={() => setActiveNav('IOC Feeds')}><span>◎</span> IOC Feeds <small>{indicators.length}</small></a>
          <a className={`nav-item ${activeNav === 'Audit Log' ? 'active' : ''}`} href="#audit-log" onClick={() => setActiveNav('Audit Log')}><span>⛓</span> Audit Log</a>
          {authUser ? (
            <div className="analyst">
              <div className="avatar">{authUser.display.slice(0, 2).toUpperCase()}</div>
              <div><strong>{authUser.display}</strong><span>{authUser.role.toUpperCase()} · authenticated</span></div>
              <button className="logout-btn" onClick={logout} title="Log out">⏻</button>
            </div>
          ) : (
            <div className="analyst">
              <div className="avatar">··</div>
              <div><strong>Not signed in</strong><span>Read-only until login</span></div>
            </div>
          )}
        </div>
      </aside>

      <section className="main-area" id="overview">
        <header className="topbar">
          <div><span className="breadcrumb">OPERATIONS</span><span className="slash"> / </span><strong>Overview</strong></div>
          <div className="top-actions"><span className="environment"><i /> DEMO ENVIRONMENT</span><span className="top-time">{apiConnected ? "API CONNECTED" : "API DISCONNECTED"}</span><span className="top-time">◷ &nbsp; BACKEND DATA</span><button className="icon-button" aria-label="Notifications" aria-expanded={notificationsOpen} onClick={() => setNotificationsOpen(!notificationsOpen)}>♧</button></div>
        </header>

        {notificationsOpen && (
          <div className="notification-panel">
            <div className="notification-heading">
              <strong>SECURITY NOTIFICATIONS</strong>
              <span>{openIncidents.length} OPEN</span>
            </div>
            {openIncidents.length === 0 ? (
              <p>No open incidents. No backend alerts to display.</p>
            ) : (
              openIncidents.slice(0, 5).map(incident => (
                <button
                  className="notification-item"
                  key={incident.id}
                  onClick={() => {
                    setSelectedIncident(incident)
                    setActiveNav('Incidents')
                    setNotificationsOpen(false)
                    document.getElementById('incidents')?.scrollIntoView({ behavior: 'smooth' })
                  }}
                >
                  <span className={`severity ${incident.severity.toLowerCase()}`}>{incident.severity}</span>
                  <span>{incident.title}</span>
                </button>
              ))
            )}
          </div>
        )}

        <div className="content">
          {!authUser && (
            <div className="login-banner">
              <strong>Sign in to AEGIS</strong>
              <span>Mutating actions (cases, evidence, asset deletes) require an authenticated session.</span>
              <div className="login-form">
                <input value={loginForm.username} onChange={e => setLoginForm({ ...loginForm, username: e.target.value })} placeholder="username" />
                <input value={loginForm.password} onChange={e => setLoginForm({ ...loginForm, password: e.target.value })} type="password" placeholder="password" />
                <button onClick={login}>SIGN IN</button>
                <small>demo: analyst/analyst · lead/lead · viewer/viewer</small>
              </div>
              {loginError && <p className="simulation-message" role="status">{loginError}</p>}
            </div>
          )}
          <section className="page-heading">
            <div><div className="eyebrow">SECURITY OPERATIONS CENTER <span> / </span> COMMAND OVERVIEW</div><h1>Threat Intelligence <em>Dashboard</em></h1><p>Global security posture and real-time operational awareness.</p></div>
            <div className="date-block"><span>MONITORING PERIOD</span><strong>LAST 24 HOURS</strong><small>DEMO DATA · NOT LIVE TELEMETRY</small></div>
          </section>

          <section className="metrics-grid">
            {metrics.map((metric) => <article className="metric-card" key={metric.label}><div className="metric-top"><span>{metric.label}</span><span className="metric-icon">{metric.icon}</span></div><div className="metric-value">{metric.value}</div><div className={`metric-detail ${metric.status}`}>{metric.status === 'warning' ? '▲' : '●'} &nbsp;{metric.detail}</div></article>)}
          </section>

          <section className="panel simulation-panel" id="simulation">
            <div className="panel-heading">
              <div>
                <span className="panel-kicker">CONTROLLED TEST ENVIRONMENT</span>
                <h2>Security Event Simulation</h2>
              </div>
              <span className="period-tag">SIMULATION</span>
            </div>

            <p className="simulation-description">
              Generate synthetic security events and observe how AEGIS processes them.
              These scenarios do not attack external systems.
            </p>

            <div className="simulation-actions">
              <button disabled={simulationBusy} onClick={() => submitSimulation({
                event_type: 'brute_force',
                source_ip: '198.51.100.10',
                severity: 'HIGH',
                description: 'Simulated repeated failed login attempts'
              })}>BRUTE-FORCE ATTEMPT</button>

              <button disabled={simulationBusy} onClick={() => submitSimulation({
                event_type: 'privilege_escalation',
                source_ip: '198.51.100.20',
                severity: 'HIGH',
                description: 'Simulated privilege escalation activity'
              })}>PRIVILEGE ESCALATION</button>

              <button disabled={simulationBusy} onClick={() => submitSimulation({
                event_type: 'malware_detection',
                source_ip: '198.51.100.30',
                severity: 'CRITICAL',
                description: 'Simulated malware detection alert'
              })}>MALWARE DETECTION</button>

              <button disabled={simulationBusy} onClick={() => submitSimulation({
                event_type: 'unauthorised_access',
                source_ip: '198.51.100.40',
                severity: 'HIGH',
                description: 'Simulated unauthorised access attempt'
              })}>UNAUTHORISED ACCESS</button>
            </div>

            <div className="simulation-custom">
              <span className="panel-kicker">CUSTOM EVENT</span>
              <div className="simulation-fields">
                <input
                  aria-label="Event type"
                  value={customEventType}
                  onChange={event => setCustomEventType(event.target.value)}
                  placeholder="Event type"
                />
                <input
                  aria-label="Source IP"
                  value={customSourceIp}
                  onChange={event => setCustomSourceIp(event.target.value)}
                  placeholder="Documentation IP address"
                />
                <input
                  aria-label="Event description"
                  value={customDescription}
                  onChange={event => setCustomDescription(event.target.value)}
                  placeholder="Event description"
                />
                <button
                  disabled={simulationBusy || !customEventType.trim() || !customSourceIp.trim() || !customDescription.trim()}
                  onClick={() => submitSimulation({
                    event_type: customEventType.trim(),
                    source_ip: customSourceIp.trim(),
                    severity: 'MEDIUM',
                    description: customDescription.trim()
                  })}
                >SEND CUSTOM EVENT</button>
              </div>
            </div>

            {simulationMessage && (
              <p className="simulation-message" role="status">{simulationMessage}</p>
            )}
          </section>

          <section className="overview-grid">
            <article className="panel globe-panel" id="intelligence">
              <div className="panel-heading"><div><span className="panel-kicker">GLOBAL INTELLIGENCE</span><h2>Threat Activity Map</h2></div><span className="live-label"><i /> SIMULATED</span></div>
              <div className="globe-stage">
                <div className="orbit orbit-one" /><div className="orbit orbit-two" />
                <div className="globe">
                  <div className="globe-grid" />
                  <div className="continent north-america" /><div className="continent europe" /><div className="continent asia" /><div className="continent south-america" />
                  <span className="map-point point-one" /><span className="map-point point-two" /><span className="map-point point-three" /><span className="map-point point-four" />
                </div>
                <div className="map-label label-na"><i /> NORTH AMERICA</div>
                <div className="map-label label-eu"><i /> EUROPE</div>
                <div className="map-label label-as"><i /> ASIA PACIFIC</div>
                <div className="map-center-caption">GLOBAL THREAT SURFACE <strong>MONITORING ACTIVE</strong></div>
              </div>
              <div className="globe-footer"><span><i className="legend red" /> HIGH RISK <b>{severityCounts.high.toString().padStart(2, "0")}</b></span><span><i className="legend amber" /> ELEVATED <b>{severityCounts.medium.toString().padStart(2, "0")}</b></span><span><i className="legend cyan" /> MONITORED <b>{severityCounts.low.toString().padStart(2, "0")}</b></span></div>
            </article>

            <article className="panel activity-panel" id="analytics">
              <div className="panel-heading"><div><span className="panel-kicker">DETECTION TELEMETRY</span><h2>Detection Activity</h2></div><span className="period-tag">24H</span></div>
              <div className="activity-total"><strong>{recentEvents.length.toLocaleString()}</strong><span>backend events in the last 24 hours</span></div>
              <div className="chart">
                {bars.map((height, index) => <div className="bar-column" key={index}><span style={{ height: `${height}%` }} /></div>)}
              </div>
              <div className="chart-axis"><span>00:00</span><span>06:00</span><span>12:00</span><span>18:00</span><span>NOW</span></div>
              <div className="activity-breakdown"><div><i className="legend cyan" /> Network <strong>{eventCategoryCounts.Network}</strong></div><div><i className="legend blue" /> Endpoint <strong>{eventCategoryCounts.Endpoint}</strong></div><div><i className="legend amber" /> Identity <strong>{eventCategoryCounts.Identity}</strong></div><div><i className="legend" /> Other <strong>{eventCategoryCounts.Other}</strong></div></div>
            </article>
          </section>

          <section className="lower-grid">
            <article className="panel incidents-panel" id="incidents">
              <div className="panel-heading"><div><span className="panel-kicker">PRIORITY RESPONSE</span><h2>Incident Queue <span className="count-badge">{openIncidents.length.toString().padStart(2, "0")}</span></h2></div><a href="#incidents" className="view-all">VIEW ALL ↗</a></div>
              <div className="incident-table">
                <div className="table-head"><span>INCIDENT</span><span>SEVERITY</span><span>SOURCE</span><span>DETECTED</span></div>
                {incidents.length === 0 ? (
                  <div className="incident-row"><div><strong>No incidents recorded</strong><small>Waiting for backend detections</small></div></div>
                ) : incidents.map((incident) => (
                  <div
                    className="incident-row"
                    key={incident.id}
                    role="button"
                    tabIndex={0}
                    aria-label={`Inspect incident ${incident.id}: ${incident.title}`}
                    onClick={() => setSelectedIncident(incident)}
                    onKeyDown={(event) => {
                      if (event.key === 'Enter' || event.key === ' ') {
                        event.preventDefault()
                        setSelectedIncident(incident)
                      }
                    }}
                  >
                    <div><strong>{incident.title}</strong><small>INC-{String(incident.id).padStart(4, '0')}</small></div>
                    <span className={`severity ${incident.severity.toLowerCase()}`}>{incident.severity}</span>
                    <code>{incident.source_ip}</code>
                    <time>{formatTime(incident.created_at)}</time>
                  </div>
                ))}
              </div>

              {selectedIncident && (
                <div className="incident-details">
                  <div className="panel-heading">
                    <div>
                      <span className="panel-kicker">INCIDENT INVESTIGATION</span>
                      <h2>INC-{String(selectedIncident.id).padStart(4, '0')}</h2>
                    </div>
                    <button
                      className="view-all"
                      onClick={() => setSelectedIncident(null)}
                    >
                      CLOSE ×
                    </button>
                  </div>
                  <h3>{selectedIncident.title}</h3>
                  <p><strong>Severity:</strong> {selectedIncident.severity}</p>
                  <p><strong>Status:</strong> {selectedIncident.status}</p>
                  <p><strong>Source IP:</strong> {selectedIncident.source_ip}</p>
                  <p><strong>Created:</strong> {formatTime(selectedIncident.created_at)}</p>
                  <p><strong>Event:</strong> {
                    events.find(event => event.id === selectedIncident.event_id)?.description
                    ?? 'Associated event details unavailable'
                  }</p>
                  <div className="incident-response-actions">
                    {selectedIncident.status === 'OPEN' && (
                      <button
                        className="view-all"
                        onClick={() => updateIncidentStatus('ACKNOWLEDGED')}
                      >
                        ACKNOWLEDGE INCIDENT
                      </button>
                    )}
                    {selectedIncident.status === 'ACKNOWLEDGED' && (
                      <button
                        className="view-all"
                        onClick={() => updateIncidentStatus('RESOLVED')}
                      >
                        RESOLVE INCIDENT
                      </button>
                    )}
                    {selectedIncident.status === 'RESOLVED' && (
                      <span className="resolved-label">INCIDENT RESOLVED</span>
                    )}
                    <button
                      className="view-all"
                      onClick={() => promoteIncidentToCase(selectedIncident)}
                    >
                      PROMOTE TO CASE
                    </button>
                  </div>
                </div>
              )}
            </article>

            <article className="panel events-panel" id="events">
              <div className="panel-heading"><div><span className="panel-kicker">BACKEND EVENT FEED</span><h2>Security Event Stream</h2></div><span className="live-label"><i /> SIMULATED</span></div>
              <div className="event-list">
                {events.length === 0 ? (
                  <div className="event-row"><div><strong>No events received</strong><p>Waiting for backend events</p></div></div>
                ) : events.map((event) => (
                  <div className="event-row" key={event.id}>
                    <time>{formatTime(event.created_at)}</time>
                    <span className={`event-indicator ${
                      event.severity.toLowerCase() === 'critical' || event.severity.toLowerCase() === 'high'
                        ? 'critical'
                        : event.severity.toLowerCase() === 'medium'
                          ? 'warning'
                          : 'success'
                    }`} />
                    <div><strong>{event.event_type.toUpperCase()}</strong>{badIps.has(event.source_ip) && <span className="ioc-badge">KNOWN BAD</span>}<p>{event.description}</p></div>
                  </div>
                ))}
              </div>
              <div className="feed-footer">DISPLAYING SIMULATED SECURITY EVENTS</div>
            </article>
          </section>

          <section className="panel reports-panel" id="reports">
            <div className="panel-heading">
              <div>
                <span className="panel-kicker">OPERATIONAL REPORTING</span>
                <h2>Security Reports</h2>
              </div>
              <div className="report-controls">
                <select
                  value={reportWindow}
                  onChange={e => setReportWindow(Number(e.target.value))}
                  aria-label="Report window"
                >
                  <option value={24}>Last 24 hours</option>
                  <option value={168}>Last 7 days</option>
                  <option value={720}>Last 30 days</option>
                </select>
                <a
                  className="view-all"
                  href={exportUrl}
                >
                  EXPORT CSV
                </a>
              </div>
            </div>

            {reportSummary === null ? (
              <p className="simulation-message">Generating report...</p>
            ) : (
              <>
                <div className="report-form">
                  <span className="panel-kicker">REPORT BUILDER</span>
                  <div className="report-form-row">
                    <label>Title
                      <input
                        value={reportForm.title}
                        onChange={e => setReportForm({ ...reportForm, title: e.target.value })}
                        placeholder="Report title"
                      />
                    </label>
                    <label>Analyst
                      <input
                        value={reportForm.analyst}
                        onChange={e => setReportForm({ ...reportForm, analyst: e.target.value })}
                        placeholder="Your name"
                      />
                    </label>
                    <label>Min severity
                      <select
                        value={reportForm.min_severity}
                        onChange={e => setReportForm({ ...reportForm, min_severity: e.target.value })}
                      >
                        <option value="LOW">LOW and above</option>
                        <option value="MEDIUM">MEDIUM and above</option>
                        <option value="HIGH">HIGH and above</option>
                        <option value="CRITICAL">CRITICAL only</option>
                      </select>
                    </label>
                  </div>

                  <div className="report-form-row">
                    <label>Event type contains
                      <input
                        value={reportForm.event_type}
                        onChange={e => setReportForm({ ...reportForm, event_type: e.target.value })}
                        placeholder="e.g. brute, malware (blank = any)"
                      />
                    </label>
                    <label>Source IP contains
                      <input
                        value={reportForm.source_ip}
                        onChange={e => setReportForm({ ...reportForm, source_ip: e.target.value })}
                        placeholder="e.g. 198.51.100 (blank = any)"
                      />
                    </label>
                  </div>

                  <label className="report-notes-label">Analyst findings / notes
                    <textarea
                      rows={3}
                      value={reportForm.notes}
                      onChange={e => setReportForm({ ...reportForm, notes: e.target.value })}
                      placeholder="Observations, containment actions, follow-ups..."
                    />
                  </label>

                  <div className="report-checks">
                    {['summary', 'by_type', 'top_ips', 'events'].map(section => (
                      <label key={section}>
                        <input
                          type="checkbox"
                          checked={reportForm.include_sections.includes(section)}
                          onChange={() => toggleReportSection(section)}
                        />
                        {section}
                      </label>
                    ))}
                  </div>

                  <div className="report-form-actions">
                    <button disabled={reportBusy} onClick={buildReport}>GENERATE PREVIEW</button>
                    <a className="view-all" href={exportUrl}>EXPORT FILTERED CSV</a>
                  </div>
                  {reportMessage && <p className="simulation-message" role="status">{reportMessage}</p>}
                </div>

                <div className="report-metrics">
                  <div><span>EVENTS</span><strong>{reportSummary.events_total}</strong></div>
                  <div><span>INCIDENTS</span><strong>{reportSummary.incidents_total}</strong></div>
                  <div><span>OPEN</span><strong>{reportSummary.incidents_by_status.OPEN ?? 0}</strong></div>
                  <div><span>RESOLVED</span><strong>{reportSummary.incidents_by_status.RESOLVED ?? 0}</strong></div>
                </div>

                <div className="report-grid">
                  <div>
                    <h3>Events by type</h3>
                    <table className="report-table">
                      <thead><tr><th>Event type</th><th>Count</th></tr></thead>
                      <tbody>
                        {reportSummary.events_by_type.length === 0
                          ? <tr><td colSpan={2}>No events in window</td></tr>
                          : reportSummary.events_by_type.map(row => (
                              <tr key={row.event_type}>
                                <td>{row.event_type}</td><td>{row.count}</td>
                              </tr>
                            ))}
                      </tbody>
                    </table>
                  </div>
                  <div>
                    <h3>Top source IPs</h3>
                    <table className="report-table">
                      <thead><tr><th>Source IP</th><th>Events</th></tr></thead>
                      <tbody>
                        {reportSummary.top_source_ips.length === 0
                          ? <tr><td colSpan={2}>No source IPs in window</td></tr>
                          : reportSummary.top_source_ips.map(row => (
                              <tr key={row.source_ip}>
                                <td><code>{row.source_ip}</code></td><td>{row.count}</td>
                              </tr>
                            ))}
                      </tbody>
                    </table>
                  </div>
                </div>

                <p className="report-meta">
                  Generated {new Date(reportSummary.generated_at).toLocaleString()} - window {reportSummary.window_hours}h
                </p>

                {builtReport && (
                  <div className="report-preview">
                    <h3>{builtReport.title}</h3>
                    <p className="report-meta">
                      Analyst: {builtReport.analyst} · window {builtReport.window_hours}h ·
                      min severity {builtReport.filters.min_severity} ·
                      event type "{builtReport.filters.event_type || 'any'}" ·
                      source IP "{builtReport.filters.source_ip || 'any'}" ·
                      {builtReport.events_total} event(s) matched
                    </p>
                    {builtReport.notes && (
                      <p className="report-notes"><strong>Findings:</strong> {builtReport.notes}</p>
                    )}
                    {builtReport.include_sections.includes('events') && (
                      <table className="report-table">
                        <thead><tr><th>Time</th><th>Type</th><th>Source IP</th><th>Severity</th></tr></thead>
                        <tbody>
                          {builtReport.events.length === 0
                            ? <tr><td colSpan={4}>No events matched the filters</td></tr>
                            : builtReport.events.map(event => (
                                <tr key={event.id}>
                                  <td>{formatTime(event.created_at)}</td>
                                  <td>{event.event_type}</td>
                                  <td><code>{event.source_ip}</code></td>
                                  <td>{event.severity}</td>
                                </tr>
                              ))}
                        </tbody>
                      </table>
                    )}
                  </div>
                )}
              </>
            )}
          </section>

          <section className="panel intel-panel" id="intel-analytics">
            <div className="classification-banner">
              {intelReport?.classification ?? 'UNCLASSIFIED // DEMO // AEGIS-TRAINING // EXERCISE ONLY'}
            </div>

            <div className="panel-heading">
              <div>
                <span className="panel-kicker">INTELLIGENCE ANALYTICS</span>
                <h2>Operational Intelligence Assessment</h2>
              </div>
              <div className="report-controls">
                <select value={intelWindow} onChange={e => setIntelWindow(Number(e.target.value))} aria-label="Intel window">
                  <option value={24}>Last 24 hours</option>
                  <option value={168}>Last 7 days</option>
                  <option value={720}>Last 30 days</option>
                </select>
                <span className="period-tag">{intelReport ? `${intelReport.events_total} EVENTS` : 'NO DATA'}</span>
              </div>
            </div>

            {intelReport === null ? (
              <p className="simulation-message">Loading intelligence assessment...</p>
            ) : (
              <>
                <div className="intel-grid">
                  <article className="intel-card">
                    <h3>Kill Chain Distribution</h3>
                    <p className="intel-note">Lockheed Martin Cyber Kill Chain — events classified by stage.</p>
                    <div className="kill-chain">
                      {intelReport.kill_chain.map(stage => (
                        <div className="kc-row" key={stage.stage}>
                          <span className="kc-label">{stage.stage}</span>
                          <div className="kc-bar"><span style={{ width: `${Math.max(stage.pct, 0.5)}%` }} /></div>
                          <span className="kc-count">{stage.count}</span>
                        </div>
                      ))}
                    </div>
                  </article>

                  <article className="intel-card">
                    <h3>MITRE ATT&CK Coverage</h3>
                    <p className="intel-note">Detected activity mapped to ATT&CK enterprise tactics.</p>
                    <div className="attack-matrix">
                      {intelReport.attack_tactics.map(tactic => (
                        <div className={`attack-cell ${tactic.count > 0 ? 'active' : 'idle'}`} key={tactic.id}>
                          <span className="attack-id">{tactic.id}</span>
                          <strong>{tactic.name}</strong>
                          <span className="attack-count">{tactic.count}</span>
                        </div>
                      ))}
                    </div>
                  </article>
                </div>

                <article className="intel-card">
                  <h3>Pattern of Life — 7 × 24 Temporal Heatmap</h3>
                  <p className="intel-note">Event density by day (rows) and hour of day (columns, UTC). Brighter = more activity.</p>
                  <div className="temporal-heatmap">
                    {intelReport.temporal_pattern.grid.map((row, dayIdx) => (
                      <div className="heatmap-row" key={dayIdx}>
                        <span className="heatmap-label">{intelReport.temporal_pattern.labels[dayIdx]}</span>
                        {row.map((value, hourIdx) => (
                          <div
                            className="heatmap-cell"
                            key={hourIdx}
                            title={`${intelReport.temporal_pattern.labels[dayIdx]} ${String(hourIdx).padStart(2, '0')}:00 — ${value} event(s)`}
                            style={{ opacity: value === 0 ? 0.08 : 0.2 + 0.8 * (value / intelReport.temporal_pattern.max) }}
                          />
                        ))}
                      </div>
                    ))}
                    <div className="heatmap-axis">
                      <span>00</span><span>06</span><span>12</span><span>18</span><span>23</span>
                    </div>
                  </div>
                </article>

                <div className="intel-grid">
                  <article className="intel-card">
                    <h3>Anomaly Detection</h3>
                    <p className="intel-note">Hourly z-score per event type. |z| ≥ 2 flagged as SPIKE / DROP.</p>
                    <table className="report-table">
                      <thead><tr><th>Event type</th><th>Count</th><th>Peak hr</th><th>z-score</th><th>Flag</th></tr></thead>
                      <tbody>
                        {intelReport.anomalies.length === 0
                          ? <tr><td colSpan={5}>No activity in window</td></tr>
                          : intelReport.anomalies.map(a => (
                              <tr key={a.event_type}>
                                <td>{a.event_type}</td>
                                <td>{a.count}</td>
                                <td>{String(a.peak_hour).padStart(2, '0')}:00</td>
                                <td>{a.z_score.toFixed(2)}</td>
                                <td><span className={`anomaly-flag ${a.flag.toLowerCase()}`}>{a.flag}</span></td>
                              </tr>
                            ))}
                      </tbody>
                    </table>
                  </article>

                  <article className="intel-card">
                    <h3>Source Reliability — Admiralty Code</h3>
                    <p className="intel-note">NATO Admiralty system: reliability (A–F) and credibility (1–6).</p>
                    <table className="report-table">
                      <thead><tr><th>Grade</th><th>Description</th><th>Events</th><th>Sources</th></tr></thead>
                      <tbody>
                        {intelReport.source_reliability.length === 0
                          ? <tr><td colSpan={4}>No source data</td></tr>
                          : intelReport.source_reliability.map(r => (
                              <tr key={r.grade}>
                                <td><strong>{r.grade}</strong></td>
                                <td>{r.description}</td>
                                <td>{r.count}</td>
                                <td>{r.sources.join(', ')}</td>
                              </tr>
                            ))}
                      </tbody>
                    </table>
                  </article>
                </div>

                <article className="intel-card">
                  <h3>Entity Link Analysis</h3>
                  <p className="intel-note">Source IPs (blue) co-occurring with event types (amber). Line weight = event count.</p>
                  <div className="link-graph-wrap">
                    <svg viewBox="0 0 600 460" role="img" aria-label="Entity link graph">
                      {intelReport.entity_graph.edges.map((edge, i) => {
                        const s = graphPositions.get(edge.source)
                        const t = graphPositions.get(edge.target)
                        if (!s || !t) return null
                        return (
                          <line
                            key={`${edge.source}-${edge.target}-${i}`}
                            x1={s.x} y1={s.y} x2={t.x} y2={t.y}
                            stroke="rgba(88,197,216,0.25)"
                            strokeWidth={Math.max(1, Math.min(6, edge.weight))}
                          />
                        )
                      })}
                      {intelReport.entity_graph.nodes.map(node => {
                        const pos = graphPositions.get(node.id)
                        if (!pos) return null
                        const fill = node.type === 'ip' ? '#58c5d8' : '#e0b355'
                        const r = Math.max(8, Math.min(22, 8 + node.weight * 1.5))
                        return (
                          <g key={node.id}>
                            <circle cx={pos.x} cy={pos.y} r={r} fill={fill} opacity={0.85} />
                            <text x={pos.x} y={pos.y + r + 14} textAnchor="middle" className="graph-label">
                              {node.label.length > 18 ? node.label.slice(0, 16) + '...' : node.label}
                            </text>
                          </g>
                        )
                      })}
                    </svg>
                  </div>
                </article>

                <article className="intel-card">
                  <h3>Analytic Assessments — ICD 203 Confidence Language</h3>
                  <p className="intel-note">Findings computed from live telemetry, expressed with intelligence-community confidence terminology.</p>
                  <div className="assessments">
                    {intelReport.assessments.map((a, i) => (
                      <div className="assessment" key={i}>
                        <span className={`confidence ${a.confidence.toLowerCase()}`}>{a.confidence} CONFIDENCE</span>
                        <p>{a.finding}</p>
                        <small>{a.basis}</small>
                      </div>
                    ))}
                  </div>
                </article>

                <article className="intel-card">
                  <h3>Analyst Case Notes</h3>
                  <p className="intel-note">Local scratchpad for observations, collection gaps, and follow-up actions. Stored in browser localStorage.</p>
                  <textarea
                    className="case-notes"
                    rows={5}
                    value={caseNotes}
                    onChange={e => setCaseNotes(e.target.value)}
                    placeholder="Observations, source gaps, recommended collection, follow-up tasks..."
                  />
                  <div className="report-form-actions">
                    <button onClick={saveCaseNotes}>SAVE NOTES</button>
                    {caseSaved && <span className="simulation-message">{caseSaved}</span>}
                  </div>
                </article>

                <p className="report-meta">
                  Generated {new Date(intelReport.generated_at).toLocaleString()} · window {intelReport.window_hours}h · {intelReport.events_total} events analysed
                </p>
              </>
            )}
          </section>

          <section className="panel assets-panel" id="asset-inventory">
            <div className="panel-heading">
              <div>
                <span className="panel-kicker">ATTACK SURFACE REGISTER</span>
                <h2>Asset Inventory <span className="count-badge">{assets.length.toString().padStart(2, '0')}</span></h2>
              </div>
              <div className="report-controls">
                <button className="view-all" onClick={seedAssets}>SEED DEMO</button>
                <button className="view-all" onClick={loadAssets}>REFRESH</button>
              </div>
            </div>

            {assetMessage && <p className="simulation-message" role="status">{assetMessage}</p>}

            <div className="report-form" style={{ marginTop: '14px' }}>
              <span className="panel-kicker">REGISTER NEW ASSET</span>
              <div className="report-form-row">
                <label>Hostname
                  <input value={assetForm.hostname} onChange={e => setAssetForm({ ...assetForm, hostname: e.target.value })} placeholder="aegis-ws-200" />
                </label>
                <label>IP address
                  <input value={assetForm.ip_address} onChange={e => setAssetForm({ ...assetForm, ip_address: e.target.value })} placeholder="10.10.3.200" />
                </label>
                <label>Operating system
                  <input value={assetForm.os} onChange={e => setAssetForm({ ...assetForm, os: e.target.value })} placeholder="Windows 11" />
                </label>
              </div>
              <div className="report-form-row">
                <label>Role
                  <select value={assetForm.role} onChange={e => setAssetForm({ ...assetForm, role: e.target.value })}>
                    {['workstation', 'server', 'domain-controller', 'web-server', 'database', 'firewall', 'vpn-gateway', 'mail-server', 'backup'].map(r => (
                      <option key={r} value={r}>{r}</option>
                    ))}
                  </select>
                </label>
                <label>Criticality
                  <select value={assetForm.criticality} onChange={e => setAssetForm({ ...assetForm, criticality: e.target.value })}>
                    {['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'].map(c => <option key={c} value={c}>{c}</option>)}
                  </select>
                </label>
                <label>Owner
                  <input value={assetForm.owner} onChange={e => setAssetForm({ ...assetForm, owner: e.target.value })} placeholder="Team / person" />
                </label>
              </div>
              <div className="report-form-actions">
                <button
                  disabled={!assetForm.hostname.trim() || !assetForm.ip_address.trim()}
                  onClick={createAsset}
                >REGISTER ASSET</button>
              </div>
            </div>

            <table className="report-table asset-table">
              <thead>
                <tr>
                  <th>Hostname</th><th>IP</th><th>OS</th><th>Role</th>
                  <th>Criticality</th><th>Owner</th><th>Status</th><th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {assets.length === 0 ? (
                  <tr><td colSpan={8}>No assets registered — click SEED DEMO to populate the training inventory.</td></tr>
                ) : assets.map(asset => (
                  <tr key={asset.id}>
                    <td><strong>{asset.hostname}</strong></td>
                    <td><code>{asset.ip_address}</code></td>
                    <td>{asset.os}</td>
                    <td>{asset.role}</td>
                    <td><span className={`severity ${asset.criticality.toLowerCase()}`}>{asset.criticality}</span></td>
                    <td>{asset.owner}</td>
                    <td>
                      <select
                        value={asset.status}
                        onChange={e => patchAsset(asset.id, { status: e.target.value })}
                      >
                        {['ACTIVE', 'MAINTENANCE', 'DECOMMISSIONED'].map(st => (
                          <option key={st} value={st}>{st}</option>
                        ))}
                      </select>
                    </td>
                    <td>
                      <button className="view-all" disabled={!isLead} title={isLead ? 'Delete asset' : 'Lead role required'} onClick={() => deleteAsset(asset.id, asset.hostname)}>DELETE{isLead ? '' : ' 🔒'}</button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </section>

          <section className="panel cases-panel" id="case-management">
            <div className="panel-heading">
              <div>
                <span className="panel-kicker">INVESTIGATION WORKFLOW</span>
                <h2>Case Management <span className="count-badge">{cases.length.toString().padStart(2, '0')}</span></h2>
              </div>
              <div className="report-controls">
                <button className="view-all" onClick={loadCases}>REFRESH</button>
              </div>
            </div>

            {caseMessage && <p className="simulation-message" role="status">{caseMessage}</p>}

            <div className="report-form" style={{ marginTop: '14px' }}>
              <span className="panel-kicker">OPEN NEW CASE</span>
              <div className="report-form-row">
                <label>Title
                  <input value={caseForm.title} onChange={e => setCaseForm({ ...caseForm, title: e.target.value })} placeholder="Credential stuffing against web-01" />
                </label>
                <label>Severity
                  <select value={caseForm.severity} onChange={e => setCaseForm({ ...caseForm, severity: e.target.value })}>
                    {['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'].map(v => <option key={v} value={v}>{v}</option>)}
                  </select>
                </label>
                <label>Priority
                  <select value={caseForm.priority} onChange={e => setCaseForm({ ...caseForm, priority: e.target.value })}>
                    {['P4', 'P3', 'P2', 'P1'].map(v => <option key={v} value={v}>{v}</option>)}
                  </select>
                </label>
              </div>
              <div className="report-form-row">
                <label>Assignee
                  <input value={caseForm.assignee} onChange={e => setCaseForm({ ...caseForm, assignee: e.target.value })} placeholder="Analyst name" />
                </label>
                <label>Linked incident (optional)
                  <select value={caseForm.incident_id} onChange={e => setCaseForm({ ...caseForm, incident_id: e.target.value })}>
                    <option value="">— none —</option>
                    {incidents.map(i => (
                      <option key={i.id} value={String(i.id)}>
                        INC-{String(i.id).padStart(4, '0')} — {i.title.slice(0, 40)}
                      </option>
                    ))}
                  </select>
                </label>
              </div>
              <label className="report-notes-label">Summary
                <textarea rows={2} value={caseForm.summary} onChange={e => setCaseForm({ ...caseForm, summary: e.target.value })} placeholder="What is this case about?" />
              </label>
              <div className="report-form-actions">
                <button disabled={!caseForm.title.trim() || !canWrite} onClick={createCase}>OPEN CASE {canWrite ? '' : '(login required)'}</button>
              </div>
            </div>

            <table className="report-table case-table">
              <thead>
                <tr><th>Case</th><th>Title</th><th>Severity</th><th>Priority</th><th>Status</th><th>Assignee</th><th>Updated</th><th></th></tr>
              </thead>
              <tbody>
                {cases.length === 0 ? (
                  <tr><td colSpan={8}>No cases yet — open one above or promote an incident to a case.</td></tr>
                ) : cases.map(c => (
                  <tr key={c.id} className={selectedCase?.id === c.id ? 'row-selected' : ''}>
                    <td><strong>{c.case_number}</strong>{c.incident_id && <small> · INC-{String(c.incident_id).padStart(4, '0')}</small>}</td>
                    <td>{c.title}</td>
                    <td><span className={`severity ${c.severity.toLowerCase()}`}>{c.severity}</span></td>
                    <td>{c.priority}</td>
                    <td>
                      <select value={c.status} disabled={!canWrite} onChange={e => patchCase(c.id, { status: e.target.value })}>
                        {['NEW', 'TRIAGED', 'INVESTIGATING', 'CONTAINED', 'CLOSED'].map(st => (
                          <option key={st} value={st}>{st}</option>
                        ))}
                      </select>
                    </td>
                    <td>{c.assignee}</td>
                    <td>{formatTime(c.updated_at)}</td>
                    <td><button className="view-all" onClick={() => openCaseRecord(c)}>OPEN</button></td>
                  </tr>
                ))}
              </tbody>
            </table>

            {selectedCase && (
              <div className="case-detail">
                <div className="panel-heading">
                  <div>
                    <span className="panel-kicker">CASE INVESTIGATION</span>
                    <h2>{selectedCase.case_number} — {selectedCase.title}</h2>
                  </div>
                  <button className="view-all" onClick={() => setSelectedCase(null)}>CLOSE ×</button>
                </div>
                <p><strong>Summary:</strong> {selectedCase.summary || '—'}</p>
                <p><strong>Severity:</strong> {selectedCase.severity} · <strong>Priority:</strong> {selectedCase.priority} · <strong>Assignee:</strong> {selectedCase.assignee}</p>

                <h3>Evidence Timeline ({caseEvidence.length})</h3>
                <div className="evidence-timeline">
                  {caseEvidence.length === 0 ? (
                    <p className="report-meta">No evidence yet — add the first entry below.</p>
                  ) : caseEvidence.map(ev => (
                    <div className="evidence-entry" key={ev.id}>
                      <span className={`evidence-kind ${ev.kind}`}>{ev.kind}</span>
                      <time>{new Date(ev.created_at).toLocaleString()}</time>
                      <p>{ev.content}</p>
                      <small>{ev.author}</small>
                    </div>
                  ))}
                </div>

                <div className="report-form" style={{ marginTop: '14px' }}>
                  <span className="panel-kicker">ADD EVIDENCE</span>
                  <div className="report-form-row">
                    <label>Kind
                      <select value={evidenceForm.kind} onChange={e => setEvidenceForm({ ...evidenceForm, kind: e.target.value })}>
                        {['note', 'artifact', 'ioc', 'action', 'finding'].map(k => <option key={k} value={k}>{k}</option>)}
                      </select>
                    </label>
                    <label>Author
                      <input value={evidenceForm.author} onChange={e => setEvidenceForm({ ...evidenceForm, author: e.target.value })} />
                    </label>
                  </div>
                  <label className="report-notes-label">Content
                    <textarea rows={2} value={evidenceForm.content} onChange={e => setEvidenceForm({ ...evidenceForm, content: e.target.value })} placeholder="Observation, IOC, containment action..." />
                  </label>
                  <div className="report-form-actions">
                    <button disabled={!evidenceForm.content.trim() || !canWrite} onClick={addEvidence}>ADD TO TIMELINE {canWrite ? '' : '(login required)'}</button>
                  </div>
                </div>
              </div>
            )}
          </section>

          <section className="panel audit-panel" id="audit-log">
            <div className="panel-heading">
              <div>
                <span className="panel-kicker">TAMPER-EVIDENT TRAIL</span>
                <h2>Audit Log <span className="count-badge">{auditRows.length.toString().padStart(3, '0')}</span></h2>
              </div>
              <div className="report-controls">
                <input
                  value={auditFilter}
                  onChange={e => setAuditFilter(e.target.value)}
                  placeholder="action contains (e.g. case, auth, asset)"
                />
                <button className="view-all" onClick={loadAudit} disabled={!authUser}>REFRESH</button>
                <button className="view-all" onClick={verifyAudit}>VERIFY CHAIN</button>
              </div>
            </div>

            {auditMessage && <p className="simulation-message" role="status">{auditMessage}</p>}
            {auditVerify && (
              <p className={`audit-verdict ${auditVerify.valid ? 'ok' : 'bad'}`}>
                {auditVerify.valid
                  ? `CHAIN VALID · ${auditVerify.rows} rows · head ${String(auditVerify.head).slice(0, 24)}...`
                  : `CHAIN BROKEN at row ${auditVerify.broken_at}`}
              </p>
            )}
            {!authUser && <p className="report-meta">Sign in as analyst or lead to read the audit log.</p>}

            <table className="report-table audit-table">
              <thead>
                <tr><th>#</th><th>Time</th><th>Actor</th><th>Role</th><th>Action</th><th>Target</th><th>Detail</th><th>Hash (head)</th></tr>
              </thead>
              <tbody>
                {auditRows.length === 0 ? (
                  <tr><td colSpan={8}>{authUser ? 'No audit rows yet — sign in, open a case, change a status.' : 'Sign in to view.'}</td></tr>
                ) : auditRows.map(r => (
                  <tr key={r.id}>
                    <td>{r.id}</td>
                    <td>{new Date(r.timestamp).toLocaleString()}</td>
                    <td>{r.actor}</td>
                    <td>{r.role}</td>
                    <td><code>{r.action}</code></td>
                    <td>{r.target}</td>
                    <td>{r.detail}</td>
                    <td><code title={r.hash}>{r.hash.slice(0, 12)}…</code></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </section>

          <section className="panel ioc-panel" id="ioc-feeds">
            <div className="panel-heading">
              <div>
                <span className="panel-kicker">THREAT INTELLIGENCE FEEDS</span>
                <h2>Indicators of Compromise <span className="count-badge">{indicators.length.toString().padStart(3, '0')}</span></h2>
              </div>
              <div className="report-controls">
                <button className="view-all" onClick={seedIndicators}>LOAD DEMO FEED</button>
                <button className="view-all" onClick={loadIndicators}>REFRESH</button>
              </div>
            </div>

            {indicatorMessage && <p className="simulation-message" role="status">{indicatorMessage}</p>}

            {indicatorStats && (
              <div className="report-metrics" style={{ marginTop: '14px' }}>
                <div><span>TOTAL IOCS</span><strong>{indicatorStats.total_indicators}</strong></div>
                <div><span>ACTIVE</span><strong>{indicatorStats.active_indicators}</strong></div>
                <div><span>EVENTS MATCHED (7d)</span><strong>{indicatorStats.events_matched}/{indicatorStats.events_window}</strong></div>
                <div><span>MATCH RATE</span><strong>{indicatorStats.match_rate_pct}%</strong></div>
              </div>
            )}

            {indicatorStats && indicatorStats.top_bad_ips.length > 0 && (
              <article className="intel-card">
                <h3>Top Known-Bad Source IPs (7d)</h3>
                <p className="intel-note">Events whose source IP is on an active indicator. These are strong escalation candidates.</p>
                <table className="report-table">
                  <thead><tr><th>Source IP</th><th>Matched events</th></tr></thead>
                  <tbody>
                    {indicatorStats.top_bad_ips.map(r => (
                      <tr key={r.ip}><td><code>{r.ip}</code> <span className="ioc-badge">KNOWN BAD</span></td><td>{r.count}</td></tr>
                    ))}
                  </tbody>
                </table>
              </article>
            )}

            <div className="report-form" style={{ marginTop: '14px' }}>
              <span className="panel-kicker">ADD INDICATOR</span>
              <div className="report-form-row">
                <label>Kind
                  <select value={indicatorForm.kind} onChange={e => setIndicatorForm({ ...indicatorForm, kind: e.target.value })}>
                    {['ip', 'domain', 'hash', 'url'].map(k => <option key={k} value={k}>{k}</option>)}
                  </select>
                </label>
                <label>Value
                  <input value={indicatorForm.value} onChange={e => setIndicatorForm({ ...indicatorForm, value: e.target.value })} placeholder="198.51.100.99" />
                </label>
                <label>Confidence
                  <select value={indicatorForm.confidence} onChange={e => setIndicatorForm({ ...indicatorForm, confidence: e.target.value })}>
                    {['LOW', 'MEDIUM', 'HIGH'].map(c => <option key={c} value={c}>{c}</option>)}
                  </select>
                </label>
              </div>
              <div className="report-form-row">
                <label>Source
                  <input value={indicatorForm.source} onChange={e => setIndicatorForm({ ...indicatorForm, source: e.target.value })} placeholder="abuse.ch / analyst / manual" />
                </label>
                <label>TTL (hours)
                  <input type="number" value={indicatorForm.ttl_hours} onChange={e => setIndicatorForm({ ...indicatorForm, ttl_hours: Number(e.target.value) })} />
                </label>
              </div>
              <label className="report-notes-label">Note
                <input value={indicatorForm.note} onChange={e => setIndicatorForm({ ...indicatorForm, note: e.target.value })} placeholder="Why this indicator matters" />
              </label>
              <div className="report-form-actions">
                <button disabled={!indicatorForm.value.trim() || !canWrite} onClick={createIndicator}>
                  ADD INDICATOR {canWrite ? '' : '(login required)'}
                </button>
              </div>
            </div>

            <table className="report-table ioc-table">
              <thead>
                <tr><th>Kind</th><th>Value</th><th>Source</th><th>Confidence</th><th>TTL (h)</th><th>Expires</th><th>Note</th><th></th></tr>
              </thead>
              <tbody>
                {indicators.length === 0 ? (
                  <tr><td colSpan={8}>No indicators yet — click LOAD DEMO FEED to populate a starter set.</td></tr>
                ) : indicators.map(i => (
                  <tr key={i.id}>
                    <td>{i.kind}</td>
                    <td><code>{i.value}</code></td>
                    <td>{i.source}</td>
                    <td><span className={`severity ${i.confidence.toLowerCase()}`}>{i.confidence}</span></td>
                    <td>{i.ttl_hours}</td>
                    <td>{i.expires_at ? new Date(i.expires_at).toLocaleString() : '—'}</td>
                    <td>{i.note}</td>
                    <td>
                      <button className="view-all" disabled={!isLead} title={isLead ? 'Delete indicator' : 'Lead role required'} onClick={() => deleteIndicator(i.id, `${i.kind}:${i.value}`)}>
                        DELETE{isLead ? '' : ' 🔒'}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </section>

          <footer className="footer"><span>AEGIS SECURITY OPERATIONS PLATFORM</span><span>INTERFACE BUILD 1.0.0 &nbsp; · &nbsp; DEMONSTRATION MODE</span></footer>
        </div>
      </section>
    </main>
  )
}

export default App
