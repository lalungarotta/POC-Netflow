"use client";

import { useState, useEffect, useCallback, useRef } from 'react';
import { Card } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { 
  Activity, 
  Shield, 
  AlertTriangle, 
  CheckCircle, 
  XCircle,
  Play,
  Pause,
  RotateCcw,
  Download,
  Network,
  Server,
  Brain,
  FileText,
  Building2,
  Clock,
  ChevronRight,
  Target,
  Info,
  AlertCircle,
} from 'lucide-react';
import { sharedSystemManager } from '@/lib/shared-netflow-system';
import { type ThreatRemediation } from '@/lib/remediation-actions';
import { ThreatLog } from '@/lib/threat-logger';

// Interfaccia per PMI clienti MSSP
interface PMIClient {
  id: string;
  name: string;
  industry: string;
  status: 'healthy' | 'warning' | 'critical';
  activeThreats: number;
  lastUpdate: number;
}

// Interfaccia per minacce persistenti
interface PersistentThreat extends ThreatLog {
  firstSeenAt: number;
  lastSeenAt: number;
}

const mockPMIs: PMIClient[] = [
  { id: 'pmi_001', name: 'Acme Manufacturing SRL', industry: 'Manifatturiero', status: 'healthy', activeThreats: 0, lastUpdate: Date.now() },
  { id: 'pmi_002', name: 'TechSoft Solutions', industry: 'IT Services', status: 'warning', activeThreats: 2, lastUpdate: Date.now() },
  { id: 'pmi_003', name: 'Retail Express SPA', industry: 'Retail', status: 'healthy', activeThreats: 0, lastUpdate: Date.now() },
  { id: 'pmi_004', name: 'Studio Legale Rossi', industry: 'Servizi Professionali', status: 'critical', activeThreats: 5, lastUpdate: Date.now() },
];

const THREAT_RETENTION_TIME = 10 * 60 * 1000; // 10 minuti

export default function NetFlowDashboard() {
  const systemRef = useRef(sharedSystemManager.getSystem());
  const remediationManagerRef = useRef(sharedSystemManager.getRemediationManager());
  const [isRunning, setIsRunning] = useState(false);
  const [stats, setStats] = useState({
    collector: { totalFlows: 0, totalPackets: 0, totalBytes: 0, uniqueSrcIPs: 0, uniqueDstIPs: 0 },
    detector: { totalAnalyzed: 0, threatsDetected: 0, threatsByType: {} },
    logs: [] as any[],
  });
  const [uptime, setUptime] = useState(0);

  // MSSP state
  const [selectedPMI, setSelectedPMI] = useState<string | null>(null);
  const [selectedThreat, setSelectedThreat] = useState<ThreatLog | null>(null);
  const [pmiClients, setPmiClients] = useState<PMIClient[]>(mockPMIs);
  const [persistentThreats, setPersistentThreats] = useState<Map<string, PersistentThreat>>(new Map());
  const threatsMapRef = useRef<Map<string, PersistentThreat>>(new Map());

  const updateStats = useCallback(() => {
    const system = systemRef.current;
    const collectorStats = system.getCollector().getStatistics();
    const detectorStats = system.getDetector().getStatistics();
    const recentLogs = system.getLogger().getRecentLogs(50);

    setStats({
      collector: collectorStats,
      detector: detectorStats,
      logs: recentLogs,
    });

    // Aggiorna anche le minacce MSSP
    const criticalThreats = recentLogs.filter(
      log => log.severity === 'critical' || log.severity === 'high' || log.severity === 'medium'
    );

    const now = Date.now();
    const currentThreatsMap = new Map(threatsMapRef.current);

    // Aggiungi nuove minacce o aggiorna quelle esistenti
    criticalThreats.forEach(threat => {
      const key = `${threat.sourceIP}-${threat.destinationIP}-${threat.threatType}`;
      if (currentThreatsMap.has(key)) {
        const existing = currentThreatsMap.get(key)!;
        currentThreatsMap.set(key, {
          ...threat,
          firstSeenAt: existing.firstSeenAt,
          lastSeenAt: now,
        });
      } else {
        currentThreatsMap.set(key, {
          ...threat,
          firstSeenAt: now,
          lastSeenAt: now,
        });
      }
    });

    // Rimuovi minacce obsolete
    for (const [key, threat] of currentThreatsMap.entries()) {
      if (now - threat.lastSeenAt > THREAT_RETENTION_TIME) {
        currentThreatsMap.delete(key);
      }
    }

    threatsMapRef.current = currentThreatsMap;
    setPersistentThreats(new Map(currentThreatsMap));

    const activeThreatsArray = Array.from(currentThreatsMap.values());

    // Distribuzione minacce tra PMI
    const updatedPMIs = mockPMIs.map((pmi, index) => {
      const pmiThreats = activeThreatsArray.filter((_, i) => i % 4 === index);
      return {
        ...pmi,
        activeThreats: pmiThreats.length,
        status: pmiThreats.length >= 3 ? 'critical' as const : pmiThreats.length > 0 ? 'warning' as const : 'healthy' as const,
        lastUpdate: Date.now(),
      };
    });
    setPmiClients(updatedPMIs);
  }, []);

  useEffect(() => {
    console.log('[Dashboard] Component mounted - checking system status');
    
    const initialStatus = systemRef.current.getStatus();
    console.log('[Dashboard] Initial system status:', initialStatus);
    setIsRunning(initialStatus.isRunning);

    const interval = setInterval(() => {
      updateStats();
      const status = systemRef.current.getStatus();
      setIsRunning(status.isRunning);
      setUptime(status.uptime);
    }, 1000);

    return () => {
      console.log('[Dashboard] Component unmounting - clearing interval only');
      clearInterval(interval);
    };
  }, [updateStats]);

  const handleStart = () => {
    console.log('[Dashboard] Starting system...');
    systemRef.current.start(2000);
    setIsRunning(true);
  };

  const handleStop = () => {
    console.log('[Dashboard] Stopping system...');
    systemRef.current.stop();
    setIsRunning(false);
  };

  const handleReset = () => {
    console.log('[Dashboard] Resetting system...');
    systemRef.current.reset();
    setIsRunning(false);
    setUptime(0);
    updateStats();
  };

  const handleExportLogs = () => {
    const logs = systemRef.current.getLogger().exportToText();
    const blob = new Blob([logs], { type: 'text/plain' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `netflow-threats-${new Date().toISOString()}.log`;
    a.click();
  };

  const handleExportCSV = () => {
    const csv = systemRef.current.getCollector().exportToCSV();
    const blob = new Blob([csv], { type: 'text/csv' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `netflow-dataset-${new Date().toISOString()}.csv`;
    a.click();
  };

  const formatBytes = (bytes: number) => {
    if (bytes === 0) return '0 B';
    const k = 1024;
    const sizes = ['B', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return `${(bytes / Math.pow(k, i)).toFixed(2)} ${sizes[i]}`;
  };

  const formatUptime = (ms: number) => {
    const seconds = Math.floor(ms / 1000);
    const minutes = Math.floor(seconds / 60);
    const hours = Math.floor(minutes / 60);
    return `${hours}h ${minutes % 60}m ${seconds % 60}s`;
  };

  const getThreatColor = (threatType: string) => {
    const colors: Record<string, string> = {
      ddos: 'bg-red-500',
      port_scan: 'bg-orange-500',
      c2_communication: 'bg-purple-500',
      data_exfiltration: 'bg-yellow-500',
    };
    return colors[threatType] || 'bg-gray-500';
  };

  const getSeverityBadge = (severity: string) => {
    const variants: Record<string, any> = {
      critical: 'destructive',
      high: 'destructive',
      medium: 'default',
      low: 'secondary',
    };
    return variants[severity] || 'secondary';
  };

  const getStatusColor = (status: string) => {
    const colors = {
      healthy: 'bg-green-500',
      warning: 'bg-yellow-500',
      critical: 'bg-red-500',
    };
    return colors[status as keyof typeof colors] || 'bg-gray-500';
  };

  const getStatusBadge = (status: string) => {
    const variants: Record<string, any> = {
      healthy: 'default',
      warning: 'default',
      critical: 'destructive',
    };
    return variants[status] || 'secondary';
  };

  const getPMIThreats = (pmiId: string): PersistentThreat[] => {
    const index = pmiClients.findIndex(p => p.id === pmiId);
    const allThreatsArray = Array.from(persistentThreats.values());
    return allThreatsArray.filter((_, i) => i % 4 === index);
  };

  const totalActiveThreats = pmiClients.reduce((sum, pmi) => sum + pmi.activeThreats, 0);
  const criticalPMIs = pmiClients.filter(p => p.status === 'critical').length;
  const warningPMIs = pmiClients.filter(p => p.status === 'warning').length;

  return (
    <div className="min-h-screen bg-gradient-to-br from-slate-50 via-blue-50 to-slate-100 dark:from-slate-950 dark:via-slate-900 dark:to-slate-950 p-6">
      <div className="max-w-7xl mx-auto space-y-6">
        {/* Header */}
        <div className="flex items-center justify-between">
          <div>
            <h1 className="text-4xl font-bold text-slate-900 dark:text-white flex items-center gap-3">
              <Shield className="w-10 h-10 text-blue-600" />
              NetFlow Threat Detection System
            </h1>
            <p className="text-slate-600 dark:text-slate-400 mt-2">
              Analisi traffico di rete e rilevamento anomalie tramite Machine Learning
            </p>
          </div>
          <div className="flex gap-3">
            {!isRunning ? (
              <Button onClick={handleStart} size="lg" className="gap-2">
                <Play className="w-4 h-4" />
                Avvia Sistema
              </Button>
            ) : (
              <Button onClick={handleStop} variant="destructive" size="lg" className="gap-2">
                <Pause className="w-4 h-4" />
                Ferma Sistema
              </Button>
            )}
            <Button onClick={handleReset} variant="outline" size="lg" className="gap-2">
              <RotateCcw className="w-4 h-4" />
              Reset
            </Button>
          </div>
        </div>

        {/* System Status */}
        <Card className="p-6 border-2">
          <div className="flex items-center justify-between mb-4">
            <h2 className="text-xl font-semibold flex items-center gap-2">
              <Activity className="w-5 h-5" />
              Stato Sistema
            </h2>
            {isRunning ? (
              <Badge className="gap-2 bg-green-500">
                <CheckCircle className="w-4 h-4" />
                ATTIVO
              </Badge>
            ) : (
              <Badge variant="secondary" className="gap-2">
                <XCircle className="w-4 h-4" />
                FERMO
              </Badge>
            )}
          </div>
          <div className="grid grid-cols-4 gap-4">
            <AgentStatus 
              icon={<Network className="w-5 h-5" />}
              name="NetFlow Simulator"
              status={isRunning ? 'active' : 'stopped'}
            />
            <AgentStatus 
              icon={<Server className="w-5 h-5" />}
              name="Collector Agent"
              status={isRunning ? 'active' : 'stopped'}
            />
            <AgentStatus 
              icon={<Brain className="w-5 h-5" />}
              name="ML Detector"
              status={isRunning ? 'active' : 'stopped'}
            />
            <AgentStatus 
              icon={<FileText className="w-5 h-5" />}
              name="Threat Logger"
              status={isRunning ? 'active' : 'stopped'}
            />
          </div>
          {isRunning && (
            <div className="mt-4 pt-4 border-t">
              <p className="text-sm text-slate-600 dark:text-slate-400">
                Uptime: <span className="font-mono font-semibold">{formatUptime(uptime)}</span>
              </p>
            </div>
          )}
        </Card>

        {/* Statistics Cards */}
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
          <StatCard
            title="Flussi Totali"
            value={stats.collector.totalFlows.toLocaleString()}
            icon={<Activity className="w-5 h-5" />}
            color="bg-blue-500"
          />
          <StatCard
            title="Pacchetti Analizzati"
            value={stats.collector.totalPackets.toLocaleString()}
            icon={<Network className="w-5 h-5" />}
            color="bg-green-500"
          />
          <StatCard
            title="Dati Totali"
            value={formatBytes(stats.collector.totalBytes)}
            icon={<Server className="w-5 h-5" />}
            color="bg-purple-500"
          />
          <StatCard
            title="Minacce Rilevate"
            value={stats.detector.threatsDetected.toLocaleString()}
            icon={<AlertTriangle className="w-5 h-5" />}
            color="bg-red-500"
          />
        </div>

        {/* Main Content Tabs */}
        <Tabs defaultValue="threats" className="space-y-4">
          <TabsList className="grid w-full grid-cols-5">
            <TabsTrigger value="threats">Minacce Rilevate</TabsTrigger>
            <TabsTrigger value="mssp">Vista MSSP</TabsTrigger>
            <TabsTrigger value="statistics">Statistiche</TabsTrigger>
            <TabsTrigger value="architecture">Architettura</TabsTrigger>
            <TabsTrigger value="export">Export Dati</TabsTrigger>
          </TabsList>

          <TabsContent value="threats" className="space-y-4">
            <Card className="p-6">
              <h3 className="text-lg font-semibold mb-4">Timeline Minacce</h3>
              {stats.logs.length === 0 ? (
                <div className="text-center py-12 text-slate-500">
                  <Shield className="w-12 h-12 mx-auto mb-3 opacity-50" />
                  <p>Nessuna minaccia rilevata</p>
                  <p className="text-sm mt-1">Avvia il sistema per iniziare il monitoraggio</p>
                </div>
              ) : (
                <div className="space-y-3 max-h-[600px] overflow-y-auto">
                  {[...stats.logs]
                    .filter((log) => log.severity !== 'low' && log.severity !== 'normal')
                    .reverse()
                    .map((log) => (
                      <ThreatCard key={log.logId} log={log} getThreatColor={getThreatColor} getSeverityBadge={getSeverityBadge} />
                    ))}
                </div>
              )}
            </Card>
          </TabsContent>

          <TabsContent value="mssp" className="space-y-4">
            <MSSPView 
              isSystemRunning={isRunning}
              pmiClients={pmiClients}
              persistentThreats={persistentThreats}
              selectedPMI={selectedPMI}
              setSelectedPMI={setSelectedPMI}
              selectedThreat={selectedThreat}
              setSelectedThreat={setSelectedThreat}
              totalActiveThreats={totalActiveThreats}
              criticalPMIs={criticalPMIs}
              warningPMIs={warningPMIs}
              getPMIThreats={getPMIThreats}
              getStatusColor={getStatusColor}
              getStatusBadge={getStatusBadge}
              getThreatColor={getThreatColor}
              getSeverityBadge={getSeverityBadge}
              remediationManager={remediationManagerRef.current}
            />
          </TabsContent>

          <TabsContent value="statistics">
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <Card className="p-6">
                <h3 className="text-lg font-semibold mb-4">Statistiche Collector</h3>
                <div className="space-y-3">
                  <StatRow label="IP Sorgente Unici" value={stats.collector.uniqueSrcIPs} />
                  <StatRow label="IP Destinazione Unici" value={stats.collector.uniqueDstIPs} />
                  <StatRow label="Flussi Totali" value={stats.collector.totalFlows} />
                  <StatRow label="Pacchetti Totali" value={stats.collector.totalPackets} />
                </div>
              </Card>

              <Card className="p-6">
                <h3 className="text-lg font-semibold mb-4">Minacce per Tipo</h3>
                <div className="space-y-3">
                  <ThreatTypeBar 
                    label="DDoS Attack" 
                    count={stats.detector.threatsByType.ddos || 0}
                    color="bg-red-500"
                  />
                  <ThreatTypeBar 
                    label="Port Scan" 
                    count={stats.detector.threatsByType.port_scan || 0}
                    color="bg-orange-500"
                  />
                  <ThreatTypeBar 
                    label="C2 Communication" 
                    count={stats.detector.threatsByType.c2_communication || 0}
                    color="bg-purple-500"
                  />
                  <ThreatTypeBar 
                    label="Data Exfiltration" 
                    count={stats.detector.threatsByType.data_exfiltration || 0}
                    color="bg-yellow-500"
                  />
                </div>
              </Card>
            </div>
          </TabsContent>

          <TabsContent value="architecture">
            <Card className="p-8">
              <h3 className="text-lg font-semibold mb-6">Architettura del Sistema</h3>
              <ArchitectureDiagram />
            </Card>
          </TabsContent>

          <TabsContent value="export">
            <Card className="p-6">
              <h3 className="text-lg font-semibold mb-4">Export Dati</h3>
              <div className="space-y-4">
                <div className="flex items-center justify-between p-4 border rounded-lg">
                  <div>
                    <h4 className="font-medium">Log Minacce (TXT)</h4>
                    <p className="text-sm text-slate-600 dark:text-slate-400">
                      Esporta tutti i log delle minacce rilevate
                    </p>
                  </div>
                  <Button onClick={handleExportLogs} className="gap-2">
                    <Download className="w-4 h-4" />
                    Scarica Log
                  </Button>
                </div>
                <div className="flex items-center justify-between p-4 border rounded-lg">
                  <div>
                    <h4 className="font-medium">Dataset NetFlow (CSV)</h4>
                    <p className="text-sm text-slate-600 dark:text-slate-400">
                      Esporta dataset completo con features per ML
                    </p>
                  </div>
                  <Button onClick={handleExportCSV} className="gap-2">
                    <Download className="w-4 h-4" />
                    Scarica CSV
                  </Button>
                </div>
              </div>
            </Card>
          </TabsContent>
        </Tabs>
      </div>
    </div>
  );
}

// MSSP View Component
function MSSPView({
  isSystemRunning,
  pmiClients,
  selectedPMI,
  setSelectedPMI,
  selectedThreat,
  setSelectedThreat,
  totalActiveThreats,
  criticalPMIs,
  warningPMIs,
  getPMIThreats,
  getStatusColor,
  getStatusBadge,
  getThreatColor,
  getSeverityBadge,
  remediationManager,
}: any) {
  return (
    <>
      {/* MSSP Overview Stats */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
        <Card className="p-6">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-sm text-slate-600 dark:text-slate-400">PMI Monitorate</p>
              <p className="text-3xl font-bold mt-1">{pmiClients.length}</p>
            </div>
            <div className="p-3 rounded-lg bg-blue-500 text-white">
              <Building2 className="w-6 h-6" />
            </div>
          </div>
        </Card>

        <Card className="p-6">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-sm text-slate-600 dark:text-slate-400">Minacce Attive</p>
              <p className="text-3xl font-bold mt-1">{totalActiveThreats}</p>
              <p className="text-xs text-slate-500 mt-1">Ultimi 10 minuti</p>
            </div>
            <div className="p-3 rounded-lg bg-red-500 text-white">
              <AlertTriangle className="w-6 h-6" />
            </div>
          </div>
        </Card>

        <Card className="p-6">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-sm text-slate-600 dark:text-slate-400">PMI in Stato Critico</p>
              <p className="text-3xl font-bold mt-1">{criticalPMIs}</p>
            </div>
            <div className="p-3 rounded-lg bg-orange-500 text-white">
              <AlertCircle className="w-6 h-6" />
            </div>
          </div>
        </Card>

        <Card className="p-6">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-sm text-slate-600 dark:text-slate-400">PMI in Attenzione</p>
              <p className="text-3xl font-bold mt-1">{warningPMIs}</p>
            </div>
            <div className="p-3 rounded-lg bg-yellow-500 text-white">
              <Info className="w-6 h-6" />
            </div>
          </div>
        </Card>
      </div>

      {/* Main MSSP Content */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* PMI List */}
        <Card className="p-6 lg:col-span-1">
          <h3 className="text-lg font-semibold mb-4 flex items-center gap-2">
            <Building2 className="w-5 h-5" />
            PMI Clienti
          </h3>
          <div className="space-y-3">
            {pmiClients.map((pmi: PMIClient) => (
              <button
                key={pmi.id}
                onClick={() => {
                  setSelectedPMI(pmi.id);
                  setSelectedThreat(null);
                }}
                className={`w-full text-left p-4 rounded-lg border-2 transition-all ${
                  selectedPMI === pmi.id
                    ? 'border-blue-500 bg-blue-50 dark:bg-blue-950'
                    : 'border-slate-200 dark:border-slate-800 hover:border-slate-300 dark:hover:border-slate-700'
                }`}
              >
                <div className="flex items-start justify-between mb-2">
                  <div className="flex-1">
                    <h4 className="font-semibold">{pmi.name}</h4>
                    <p className="text-xs text-slate-500 dark:text-slate-400">{pmi.industry}</p>
                  </div>
                  <ChevronRight className="w-5 h-5 text-slate-400" />
                </div>
                <div className="flex items-center justify-between mt-2">
                  <Badge variant={getStatusBadge(pmi.status)} className="gap-1">
                    <div className={`w-2 h-2 rounded-full ${getStatusColor(pmi.status)}`} />
                    {pmi.status === 'healthy' ? 'Sicuro' : pmi.status === 'warning' ? 'Attenzione' : 'Critico'}
                  </Badge>
                  {pmi.activeThreats > 0 && (
                    <span className="text-sm font-semibold text-red-600 dark:text-red-400">
                      {pmi.activeThreats} minacce
                    </span>
                  )}
                </div>
              </button>
            ))}
          </div>
        </Card>

        {/* Threats & Details */}
        <div className="lg:col-span-2 space-y-6">
          {!selectedPMI ? (
            <Card className="p-12 text-center">
              <Target className="w-16 h-16 mx-auto mb-4 text-slate-300 dark:text-slate-700" />
              <h3 className="text-xl font-semibold mb-2">Seleziona una PMI</h3>
              <p className="text-slate-600 dark:text-slate-400">
                Seleziona una PMI dalla lista per visualizzare le minacce attive e le azioni consigliate
              </p>
            </Card>
          ) : (
            <>
              {/* PMI Details */}
              <Card className="p-6">
                <div className="flex items-center justify-between mb-4">
                  <div>
                    <h3 className="text-xl font-semibold">
                      {pmiClients.find((p: PMIClient) => p.id === selectedPMI)?.name}
                    </h3>
                    <p className="text-sm text-slate-600 dark:text-slate-400 flex items-center gap-2 mt-1">
                      <Clock className="w-4 h-4" />
                      Ultimo aggiornamento: {new Date().toLocaleTimeString('it-IT')}
                    </p>
                  </div>
                  <Badge
                    variant={getStatusBadge(pmiClients.find((p: PMIClient) => p.id === selectedPMI)?.status || 'healthy')}
                    className="gap-2"
                  >
                    <div className={`w-2 h-2 rounded-full ${getStatusColor(pmiClients.find((p: PMIClient) => p.id === selectedPMI)?.status || 'healthy')}`} />
                    {pmiClients.find((p: PMIClient) => p.id === selectedPMI)?.status === 'healthy' ? 'Sicuro' : 
                     pmiClients.find((p: PMIClient) => p.id === selectedPMI)?.status === 'warning' ? 'Attenzione' : 'Critico'}
                  </Badge>
                </div>

                {/* Threats for selected PMI */}
                <div>
                  <h4 className="font-semibold mb-3 flex items-center gap-2">
                    <AlertTriangle className="w-5 h-5" />
                    Minacce Rilevate (Attive negli ultimi 10 minuti)
                  </h4>
                  {getPMIThreats(selectedPMI).length === 0 ? (
                    <div className="text-center py-8 text-slate-500">
                      <CheckCircle className="w-12 h-12 mx-auto mb-3 text-green-500" />
                      <p className="font-medium">Nessuna minaccia attiva</p>
                      <p className="text-sm mt-1">La PMI è al sicuro</p>
                    </div>
                  ) : (
                    <div className="space-y-3 max-h-[500px] overflow-y-auto">
                      {getPMIThreats(selectedPMI).map((threat: any) => (
                        <button
                          key={threat.logId}
                          onClick={() => {
                            setSelectedThreat(threat);
                          }}
                          className={`w-full text-left p-4 rounded-lg border-2 transition-all ${
                            selectedThreat?.logId === threat.logId
                              ? 'border-red-500 bg-red-50 dark:bg-red-950'
                              : 'border-slate-200 dark:border-slate-800 hover:border-slate-300 dark:hover:border-slate-700'
                          }`}
                        >
                          <div className="flex items-start justify-between mb-2">
                            <div className="flex items-center gap-2">
                              <div className={`w-2 h-2 rounded-full ${getThreatColor(threat.threatType)}`} />
                              <span className="font-semibold text-sm uppercase tracking-wide">
                                {threat.threatType.replace('_', ' ')}
                              </span>
                              <Badge variant={getSeverityBadge(threat.severity)}>
                                {threat.severity}
                              </Badge>
                            </div>
                            <span className="text-xs text-slate-500">{threat.dateTime}</span>
                          </div>
                          <p className="text-sm mb-2">{threat.description}</p>
                          <div className="flex items-center justify-between text-xs text-slate-600 dark:text-slate-400">
                            <span className="font-mono">{threat.sourceIP} → {threat.destinationIP}</span>
                            <span>Confidence: {(threat.confidence * 100).toFixed(0)}%</span>
                          </div>
                          <div className="mt-2 pt-2 border-t">
                            <p className="text-xs text-blue-600 dark:text-blue-400 font-semibold">
                              👆 Clicca per vedere le AZIONI DI REMEDIATION CONSIGLIATE
                            </p>
                          </div>
                        </button>
                      ))}
                    </div>
                  )}
                </div>
              </Card>

              {/* Remediation Actions */}
              {selectedThreat && (
                <Card className="p-8 border-4 border-red-600 bg-gradient-to-br from-red-50 to-orange-50 dark:from-red-950 dark:to-orange-950 shadow-2xl">
                  <div className="flex items-center gap-3 mb-6 pb-4 border-b-2 border-red-300 dark:border-red-700">
                    <div className="p-3 rounded-lg bg-red-600 text-white animate-pulse">
                      <Target className="w-8 h-8" />
                    </div>
                    <div>
                      <h3 className="text-2xl font-black text-red-700 dark:text-red-300">
                        AZIONI DI REMEDIATION CONSIGLIATE
                      </h3>
                      <p className="text-sm text-red-600 dark:text-red-400 font-medium mt-1">
                        Minaccia: {selectedThreat.threatType.replace('_', ' ').toUpperCase()}
                      </p>
                    </div>
                  </div>
                  
                  <RemediationPanel
                    threat={selectedThreat}
                    remediation={remediationManager.getRemediation(selectedThreat.threatType)}
                  />
                </Card>
              )}
            </>
          )}
        </div>
      </div>
    </>
  );
}

function AgentStatus({ icon, name, status }: { icon: React.ReactNode; name: string; status: string }) {
  return (
    <div className="flex items-center gap-3 p-3 bg-slate-50 dark:bg-slate-900 rounded-lg">
      <div className={`p-2 rounded ${status === 'active' ? 'bg-green-100 text-green-600 dark:bg-green-900 dark:text-green-400' : 'bg-slate-200 text-slate-500 dark:bg-slate-800'}`}>
        {icon}
      </div>
      <div>
        <p className="text-sm font-medium">{name}</p>
        <p className="text-xs text-slate-500">
          {status === 'active' ? 'Attivo' : 'Fermo'}
        </p>
      </div>
    </div>
  );
}

function StatCard({ title, value, icon, color }: any) {
  return (
    <Card className="p-6">
      <div className="flex items-center justify-between">
        <div>
          <p className="text-sm text-slate-600 dark:text-slate-400">{title}</p>
          <p className="text-2xl font-bold mt-1">{value}</p>
        </div>
        <div className={`p-3 rounded-lg ${color} text-white`}>
          {icon}
        </div>
      </div>
    </Card>
  );
}

function ThreatCard({ log, getThreatColor, getSeverityBadge }: any) {
  return (
    <div className="border rounded-lg p-4 hover:bg-slate-50 dark:hover:bg-slate-900 transition-colors">
      <div className="flex items-start justify-between mb-2">
        <div className="flex items-center gap-2">
          <div className={`w-2 h-2 rounded-full ${getThreatColor(log.threatType)}`} />
          <span className="font-semibold text-sm uppercase tracking-wide">
            {log.threatType.replace('_', ' ')}
          </span>
          <Badge variant={getSeverityBadge(log.severity)}>
            {log.severity}
          </Badge>
        </div>
        <span className="text-xs text-slate-500">{log.dateTime}</span>
      </div>
      <p className="text-sm mb-3">{log.description}</p>
      <div className="grid grid-cols-2 gap-2 text-xs">
        <div className="flex items-center gap-1 text-slate-600 dark:text-slate-400">
          <span className="font-medium">Source:</span>
          <span className="font-mono">{log.sourceIP}:{log.sourcePort}</span>
        </div>
        <div className="flex items-center gap-1 text-slate-600 dark:text-slate-400">
          <span className="font-medium">Dest:</span>
          <span className="font-mono">{log.destinationIP}:{log.destinationPort}</span>
        </div>
        <div className="flex items-center gap-1 text-slate-600 dark:text-slate-400">
          <span className="font-medium">Confidence:</span>
          <span>{(log.confidence * 100).toFixed(1)}%</span>
        </div>
        <div className="flex items-center gap-1 text-slate-600 dark:text-slate-400">
          <span className="font-medium">Packets:</span>
          <span>{log.packets}</span>
        </div>
      </div>
      <div className="mt-2 pt-2 border-t">
        <p className="text-xs text-blue-600 dark:text-blue-400">
          <span className="font-medium">Action:</span> {log.actionTaken}
        </p>
      </div>
    </div>
  );
}

function StatRow({ label, value }: { label: string; value: number }) {
  return (
    <div className="flex justify-between items-center">
      <span className="text-sm text-slate-600 dark:text-slate-400">{label}</span>
      <span className="font-semibold">{value.toLocaleString()}</span>
    </div>
  );
}

function ThreatTypeBar({ label, count, color }: any) {
  const maxCount = 50;
  const percentage = Math.min((count / maxCount) * 100, 100);
  
  return (
    <div>
      <div className="flex justify-between text-sm mb-1">
        <span>{label}</span>
        <span className="font-semibold">{count}</span>
      </div>
      <div className="w-full bg-slate-200 dark:bg-slate-800 rounded-full h-2">
        <div 
          className={`h-2 rounded-full ${color} transition-all duration-500`}
          style={{ width: `${percentage}%` }}
        />
      </div>
    </div>
  );
}

function RemediationPanel({ threat, remediation }: { threat: ThreatLog; remediation: ThreatRemediation }) {
  return (
    <div className="space-y-6">
      {/* Summary */}
      <div className={`p-5 rounded-xl border-3 shadow-lg ${
        remediation.riskLevel === 'critical' ? 'border-red-700 bg-red-100 dark:bg-red-900' :
        remediation.riskLevel === 'high' ? 'border-orange-700 bg-orange-100 dark:bg-orange-900' :
        'border-yellow-700 bg-yellow-100 dark:bg-yellow-900'
      }`}>
        <div className="flex items-start gap-4">
          <AlertTriangle className="w-8 h-8 flex-shrink-0 text-red-700 dark:text-red-300 animate-pulse" />
          <div>
            <h4 className="font-black text-xl mb-2 text-red-800 dark:text-red-200">
              ⚠️ LIVELLO DI RISCHIO: {remediation.riskLevel.toUpperCase()}
            </h4>
            <p className="text-base font-semibold text-red-900 dark:text-red-100">{remediation.summary}</p>
          </div>
        </div>
      </div>

      {/* Immediate Actions */}
      {remediation.immediateActions.length > 0 && (
        <div>
          <h4 className="text-xl font-black mb-4 flex items-center gap-3 text-red-700 dark:text-red-300">
            <div className="w-4 h-4 rounded-full bg-red-600 animate-pulse" />
            🔴 AZIONI IMMEDIATE (Priorità Massima)
          </h4>
          <div className="space-y-4">
            {remediation.immediateActions.map((action, index) => (
              <ActionCard key={index} action={action} />
            ))}
          </div>
        </div>
      )}

      {/* Follow-up Actions */}
      {remediation.followUpActions.length > 0 && (
        <div>
          <h4 className="text-xl font-black mb-4 text-orange-700 dark:text-orange-300">
            📋 AZIONI DI FOLLOW-UP
          </h4>
          <div className="space-y-4">
            {remediation.followUpActions.map((action, index) => (
              <ActionCard key={index} action={action} />
            ))}
          </div>
        </div>
      )}

      {/* Prevention Measures */}
      {remediation.preventionMeasures.length > 0 && (
        <div>
          <h4 className="text-xl font-black mb-4 text-blue-700 dark:text-blue-300">
            🛡️ MISURE PREVENTIVE PER IL FUTURO
          </h4>
          <ul className="space-y-3">
            {remediation.preventionMeasures.map((measure, index) => (
              <li key={index} className="flex items-start gap-3 text-base font-medium p-4 bg-white dark:bg-slate-800 rounded-lg shadow border-2 border-blue-200 dark:border-blue-800">
                <CheckCircle className="w-6 h-6 text-green-600 mt-0.5 flex-shrink-0" />
                <span className="text-slate-800 dark:text-slate-200">{measure}</span>
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}

function ActionCard({ action }: { action: any }) {
  const priorityColors = {
    immediate: 'border-red-700 bg-red-100 dark:bg-red-900 shadow-red-200 dark:shadow-red-950',
    high: 'border-orange-700 bg-orange-100 dark:bg-orange-900 shadow-orange-200 dark:shadow-orange-950',
    medium: 'border-yellow-700 bg-yellow-100 dark:bg-yellow-900 shadow-yellow-200 dark:shadow-yellow-950',
    low: 'border-blue-700 bg-blue-100 dark:bg-blue-900 shadow-blue-200 dark:shadow-blue-950',
  };

  const categoryIcons = {
    network: <Network className="w-6 h-6" />,
    endpoint: <Target className="w-6 h-6" />,
    monitoring: <Shield className="w-6 h-6" />,
    investigation: <AlertCircle className="w-6 h-6" />,
  };

  return (
    <div className={`p-6 rounded-xl border-3 shadow-xl ${priorityColors[action.priority as keyof typeof priorityColors]}`}>
      <div className="flex items-start justify-between mb-4">
        <div className="flex items-center gap-3">
          <div className="p-2 bg-slate-800 dark:bg-slate-200 text-white dark:text-slate-900 rounded-lg">
            {categoryIcons[action.category as keyof typeof categoryIcons]}
          </div>
          <h5 className="text-lg font-black text-slate-900 dark:text-slate-100">{action.action}</h5>
        </div>
        <Badge variant="outline" className="capitalize font-bold text-sm px-3 py-1">
          {action.category}
        </Badge>
      </div>
      <p className="text-base font-medium mb-4 leading-relaxed text-slate-800 dark:text-slate-200">
        {action.description}
      </p>
      {action.technicalDetails && (
        <div className="mt-4 p-5 bg-slate-950 dark:bg-black rounded-lg border-2 border-green-500 shadow-lg">
          <div className="flex items-center gap-2 mb-3">
            <div className="px-3 py-1 bg-green-600 text-white text-xs font-black rounded">
              💻 COMANDO TECNICO
            </div>
          </div>
          <pre className="text-sm font-mono text-green-400 whitespace-pre-wrap break-all leading-relaxed">
            {action.technicalDetails}
          </pre>
        </div>
      )}
    </div>
  );
}

function ArchitectureDiagram() {
  return (
    <div className="space-y-8">
      <div className="text-center">
        <h4 className="font-semibold text-lg mb-2">Pipeline di Elaborazione NetFlow</h4>
        <p className="text-sm text-slate-600 dark:text-slate-400">
          Architettura a 4 agenti per la rilevazione delle minacce di rete
        </p>
      </div>
      
      <div className="flex items-center justify-between gap-4">
        <ArchitectureBlock
          icon={<Network className="w-8 h-8" />}
          title="NetFlow Simulator"
          description="Genera traffico di rete simulato e pacchetti NetFlow v5"
          color="bg-blue-500"
          features={[
            'Traffico normale (HTTP, HTTPS, DNS)',
            'Simulazione DDoS attack',
            'Simulazione Port Scan',
            'Simulazione C2 beaconing'
          ]}
        />
        
        <Arrow />
        
        <ArchitectureBlock
          icon={<Server className="w-8 h-8" />}
          title="Collector Agent"
          description="Raccoglie e analizza i pacchetti NetFlow"
          color="bg-green-500"
          features={[
            'Parsing pacchetti NetFlow',
            'Feature engineering',
            'Calcolo metriche statistiche',
            'Export dataset CSV'
          ]}
        />
        
        <Arrow />
        
        <ArchitectureBlock
          icon={<Brain className="w-8 h-8" />}
          title="ML Detector"
          description="Algoritmi di ML per rilevazione anomalie"
          color="bg-purple-500"
          features={[
            'Rilevamento DDoS',
            'Rilevamento Port Scan',
            'Rilevamento C2',
            'Rilevamento Data Exfiltration'
          ]}
        />
        
        <Arrow />
        
        <ArchitectureBlock
          icon={<FileText className="w-8 h-8" />}
          title="Threat Logger"
          description="Sistema di logging delle minacce"
          color="bg-red-500"
          features={[
            'Log timestampati',
            'Classificazione severità',
            'Azioni correttive suggerite',
            'Export report TXT/JSON'
          ]}
        />
      </div>

      <div className="mt-8 p-6 bg-blue-50 dark:bg-blue-950 rounded-lg border-2 border-blue-200 dark:border-blue-800">
        <h4 className="font-semibold mb-3 flex items-center gap-2">
          <AlertTriangle className="w-5 h-5 text-blue-600" />
          Caratteristiche della POC
        </h4>
        <ul className="space-y-2 text-sm text-slate-700 dark:text-slate-300">
          <li>• <strong>Simulazione Realistica:</strong> Traffico di rete normale + pattern di attacco</li>
          <li>• <strong>Feature Engineering:</strong> 18+ features estratte dai flussi NetFlow</li>
          <li>• <strong>ML Anomaly Detection:</strong> Algoritmi statistici per rilevamento DDoS, Port Scan, C2</li>
          <li>• <strong>Real-time Processing:</strong> Analisi continua con aggiornamento ogni 2 secondi</li>
          <li>• <strong>Export & Logging:</strong> Dataset CSV per training ML + log dettagliati delle minacce</li>
        </ul>
      </div>
    </div>
  );
}

function ArchitectureBlock({ icon, title, description, color, features }: any) {
  return (
    <div className="flex-1 border-2 rounded-lg p-4 bg-white dark:bg-slate-900">
      <div className={`w-12 h-12 rounded-lg ${color} flex items-center justify-center text-white mb-3`}>
        {icon}
      </div>
      <h5 className="font-semibold mb-1">{title}</h5>
      <p className="text-xs text-slate-600 dark:text-slate-400 mb-3">{description}</p>
      <ul className="space-y-1">
        {features.map((feature: string, i: number) => (
          <li key={i} className="text-xs flex items-start gap-1">
            <CheckCircle className="w-3 h-3 text-green-500 mt-0.5 flex-shrink-0" />
            <span>{feature}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}

function Arrow() {
  return (
    <div className="flex items-center">
      <div className="w-8 h-0.5 bg-slate-300 dark:bg-slate-700" />
      <div className="w-0 h-0 border-t-4 border-b-4 border-l-4 border-transparent border-l-slate-300 dark:border-l-slate-700" />
    </div>
  );
}