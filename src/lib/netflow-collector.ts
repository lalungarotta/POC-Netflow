// NetFlow Collector Agent
// Receives NetFlow packets, parses them, and performs feature engineering for ML

import { NetFlowPacket, NetFlowV5Record } from './netflow-simulator';

export interface FlowFeatures {
  // Original NetFlow fields
  srcAddr: string;
  dstAddr: string;
  srcPort: number;
  dstPort: number;
  protocol: number;
  packets: number;
  bytes: number;
  duration: number;
  tcpFlags: number;
  tos: number;
  
  // Engineered features for ML
  bytesPerPacket: number;
  packetsPerSecond: number;
  bytesPerSecond: number;
  flowDurationMs: number;
  
  // Behavioral features
  srcAddrFrequency: number;
  dstAddrFrequency: number;
  srcPortEntropy: number;
  dstPortEntropy: number;
  
  // Timestamp
  timestamp: number;
  flowId: string;
}

export interface CollectorStats {
  totalFlows: number;
  totalPackets: number;
  totalBytes: number;
  uniqueSrcIPs: number;
  uniqueDstIPs: number;
  protocolDistribution: Record<number, number>;
  lastUpdateTime: number;
}

export class NetFlowCollector {
  private flows: FlowFeatures[] = [];
  private srcAddrCount: Map<string, number> = new Map();
  private dstAddrCount: Map<string, number> = new Map();
  private srcPortCount: Map<number, number> = new Map();
  private dstPortCount: Map<number, number> = new Map();
  private protocolCount: Map<number, number> = new Map();
  private flowIdCounter: number = 0;

  collectPacket(packet: NetFlowPacket): FlowFeatures[] {
    const features: FlowFeatures[] = [];

    for (const record of packet.records) {
      const flowFeature = this.extractFeatures(record, packet.timestamp);
      features.push(flowFeature);
      this.flows.push(flowFeature);
      
      // Update statistics
      this.updateStatistics(record);
    }

    return features;
  }

  private extractFeatures(record: NetFlowV5Record, timestamp: number): FlowFeatures {
    const duration = record.last - record.first;
    const durationSeconds = duration / 1000;
    
    // Calculate basic rates
    const bytesPerPacket = record.packets > 0 ? record.bytes / record.packets : 0;
    const packetsPerSecond = durationSeconds > 0 ? record.packets / durationSeconds : 0;
    const bytesPerSecond = durationSeconds > 0 ? record.bytes / durationSeconds : 0;

    // Update frequency counters
    this.srcAddrCount.set(record.srcAddr, (this.srcAddrCount.get(record.srcAddr) || 0) + 1);
    this.dstAddrCount.set(record.dstAddr, (this.dstAddrCount.get(record.dstAddr) || 0) + 1);
    this.srcPortCount.set(record.srcPort, (this.srcPortCount.get(record.srcPort) || 0) + 1);
    this.dstPortCount.set(record.dstPort, (this.dstPortCount.get(record.dstPort) || 0) + 1);

    return {
      srcAddr: record.srcAddr,
      dstAddr: record.dstAddr,
      srcPort: record.srcPort,
      dstPort: record.dstPort,
      protocol: record.protocol,
      packets: record.packets,
      bytes: record.bytes,
      duration: durationSeconds,
      tcpFlags: record.tcpFlags,
      tos: record.tos,
      bytesPerPacket,
      packetsPerSecond,
      bytesPerSecond,
      flowDurationMs: duration,
      srcAddrFrequency: this.srcAddrCount.get(record.srcAddr) || 1,
      dstAddrFrequency: this.dstAddrCount.get(record.dstAddr) || 1,
      srcPortEntropy: this.calculateEntropy(this.srcPortCount),
      dstPortEntropy: this.calculateEntropy(this.dstPortCount),
      timestamp,
      flowId: `flow_${this.flowIdCounter++}`,
    };
  }

  private calculateEntropy(countMap: Map<number, number>): number {
    const total = Array.from(countMap.values()).reduce((a, b) => a + b, 0);
    if (total === 0) return 0;

    let entropy = 0;
    for (const count of countMap.values()) {
      const probability = count / total;
      if (probability > 0) {
        entropy -= probability * Math.log2(probability);
      }
    }
    return entropy;
  }

  private updateStatistics(record: NetFlowV5Record): void {
    this.protocolCount.set(
      record.protocol,
      (this.protocolCount.get(record.protocol) || 0) + 1
    );
  }

  getStatistics(): CollectorStats {
    return {
      totalFlows: this.flows.length,
      totalPackets: this.flows.reduce((sum, f) => sum + f.packets, 0),
      totalBytes: this.flows.reduce((sum, f) => sum + f.bytes, 0),
      uniqueSrcIPs: this.srcAddrCount.size,
      uniqueDstIPs: this.dstAddrCount.size,
      protocolDistribution: Object.fromEntries(this.protocolCount),
      lastUpdateTime: Date.now(),
    };
  }

  getAllFlows(): FlowFeatures[] {
    return [...this.flows];
  }

  getRecentFlows(count: number = 100): FlowFeatures[] {
    return this.flows.slice(-count);
  }

  exportToCSV(): string {
    const headers = [
      'flowId', 'timestamp', 'srcAddr', 'dstAddr', 'srcPort', 'dstPort',
      'protocol', 'packets', 'bytes', 'duration', 'bytesPerPacket',
      'packetsPerSecond', 'bytesPerSecond', 'tcpFlags', 'tos',
      'srcAddrFrequency', 'dstAddrFrequency', 'srcPortEntropy', 'dstPortEntropy'
    ].join(',');

    const rows = this.flows.map(flow => [
      flow.flowId,
      flow.timestamp,
      flow.srcAddr,
      flow.dstAddr,
      flow.srcPort,
      flow.dstPort,
      flow.protocol,
      flow.packets,
      flow.bytes,
      flow.duration,
      flow.bytesPerPacket.toFixed(2),
      flow.packetsPerSecond.toFixed(2),
      flow.bytesPerSecond.toFixed(2),
      flow.tcpFlags,
      flow.tos,
      flow.srcAddrFrequency,
      flow.dstAddrFrequency,
      flow.srcPortEntropy.toFixed(4),
      flow.dstPortEntropy.toFixed(4),
    ].join(','));

    return [headers, ...rows].join('\n');
  }

  clear(): void {
    this.flows = [];
    this.srcAddrCount.clear();
    this.dstAddrCount.clear();
    this.srcPortCount.clear();
    this.dstPortCount.clear();
    this.protocolCount.clear();
  }
}
