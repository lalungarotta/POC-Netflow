// Threat Logging System
// Writes detected anomalies to log with full event details

import { AnomalyDetection, ThreatType } from './ml-anomaly-detector';

export interface ThreatLog {
  logId: string;
  timestamp: string;
  dateTime: string;
  threatType: ThreatType;
  severity: 'low' | 'medium' | 'high' | 'critical';
  confidence: number;
  description: string;
  sourceIP: string;
  destinationIP: string;
  sourcePort: number;
  destinationPort: number;
  protocol: string;
  packets: number;
  bytes: number;
  duration: number;
  bytesPerSecond: number;
  flowId: string;
  actionTaken: string;
}

export class ThreatLogger {
  private logs: ThreatLog[] = [];
  private logIdCounter: number = 0;

  logThreat(detection: AnomalyDetection): ThreatLog {
    const now = new Date();
    const severity = this.calculateSeverity(detection);
    
    const log: ThreatLog = {
      logId: `LOG_${String(this.logIdCounter++).padStart(6, '0')}`,
      timestamp: now.toISOString(),
      dateTime: now.toLocaleString('it-IT', {
        year: 'numeric',
        month: '2-digit',
        day: '2-digit',
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit',
      }),
      threatType: detection.threatType,
      severity,
      confidence: detection.confidence,
      description: detection.description,
      sourceIP: detection.srcAddr,
      destinationIP: detection.dstAddr,
      sourcePort: detection.srcPort,
      destinationPort: detection.dstPort,
      protocol: this.getProtocolName(detection.features.packets),
      packets: detection.features.packets,
      bytes: detection.features.bytes,
      duration: detection.features.duration,
      bytesPerSecond: detection.features.bytesPerSecond,
      flowId: detection.flowId,
      actionTaken: this.determineAction(detection.threatType, severity),
    };

    this.logs.push(log);
    return log;
  }

  private calculateSeverity(detection: AnomalyDetection): 'low' | 'medium' | 'high' | 'critical' {
    const { threatType, confidence } = detection;

    if (threatType === 'ddos' && confidence > 0.8) return 'critical';
    if (threatType === 'c2_communication' && confidence > 0.8) return 'critical';
    if (threatType === 'data_exfiltration') return 'high';
    if (threatType === 'port_scan' && confidence > 0.7) return 'high';
    if (confidence > 0.7) return 'medium';
    return 'low';
  }

  private getProtocolName(protocol: number): string {
    const protocols: Record<number, string> = {
      1: 'ICMP',
      6: 'TCP',
      17: 'UDP',
    };
    return protocols[protocol] || `Protocol ${protocol}`;
  }

  private determineAction(threatType: ThreatType, severity: string): string {
    const actions: Record<string, string> = {
      'ddos-critical': 'Block source IPs, Enable rate limiting',
      'ddos-high': 'Monitor closely, Prepare mitigation',
      'port_scan-high': 'Block source IP temporarily',
      'port_scan-medium': 'Log and monitor',
      'c2_communication-critical': 'Isolate infected host, Block C2 server',
      'c2_communication-high': 'Alert security team, Investigate host',
      'data_exfiltration-high': 'Block connection, Investigate source',
    };

    const key = `${threatType}-${severity}`;
    return actions[key] || 'Log and monitor';
  }

  getLogs(): ThreatLog[] {
    return [...this.logs];
  }

  getRecentLogs(count: number = 100): ThreatLog[] {
    return this.logs.slice(-count);
  }

  getLogsByThreatType(threatType: ThreatType): ThreatLog[] {
    return this.logs.filter(log => log.threatType === threatType);
  }

  getLogsBySeverity(severity: string): ThreatLog[] {
    return this.logs.filter(log => log.severity === severity);
  }

  exportToText(): string {
    const lines = [
      '='.repeat(120),
      'NETFLOW THREAT DETECTION SYSTEM - SECURITY LOG',
      '='.repeat(120),
      `Generated: ${new Date().toLocaleString('it-IT')}`,
      `Total Threats Logged: ${this.logs.length}`,
      '='.repeat(120),
      '',
    ];

    for (const log of this.logs) {
      lines.push(
        `[${log.dateTime}] ${log.logId}`,
        `Threat Type: ${log.threatType.toUpperCase().replace('_', ' ')}`,
        `Severity: ${log.severity.toUpperCase()} | Confidence: ${(log.confidence * 100).toFixed(1)}%`,
        `Description: ${log.description}`,
        `Source: ${log.sourceIP}:${log.sourcePort} -> Destination: ${log.destinationIP}:${log.destinationPort}`,
        `Traffic: ${log.packets} packets, ${(log.bytes / 1024).toFixed(2)} KB, Duration: ${log.duration.toFixed(2)}s`,
        `Action Taken: ${log.actionTaken}`,
        '-'.repeat(120),
        ''
      );
    }

    return lines.join('\n');
  }

  exportToJSON(): string {
    return JSON.stringify(this.logs, null, 2);
  }

  clear(): void {
    this.logs = [];
  }
}
