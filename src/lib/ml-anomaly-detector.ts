// ML Anomaly Detection Agent
// Detects DDoS attacks, port scanning, and C2 communications using statistical analysis
// Enhanced with ML algorithms: Isolation Forest, K-Means, and DBSCAN

import { FlowFeatures } from './netflow-collector';
import {
  MLEnsembleDetector,
  MLDetectionResult,
  MLFeatureExtractor,
} from './ml-algorithms';

export type ThreatType = 'ddos' | 'port_scan' | 'c2_communication' | 'data_exfiltration' | 'normal';

export interface AnomalyDetection {
  flowId: string;
  threatType: ThreatType;
  confidence: number;
  description: string;
  srcAddr: string;
  dstAddr: string;
  srcPort: number;
  dstPort: number;
  timestamp: number;
  features: {
    packets: number;
    bytes: number;
    duration: number;
    bytesPerSecond: number;
  };
  mlDetection?: MLDetectionResult; // ML detection details
}

export interface DetectorStats {
  totalAnalyzed: number;
  threatsDetected: number;
  threatsByType: Record<ThreatType, number>;
  lastAnalysisTime: number;
  mlStats?: {
    mlDetections: number;
    mlTrainingStatus: boolean;
    mlAlgorithmsUsed: string[];
  };
}

export class MLAnomalyDetector {
  private detections: AnomalyDetection[] = [];
  private stats: DetectorStats = {
    totalAnalyzed: 0,
    threatsDetected: 0,
    threatsByType: {
      ddos: 0,
      port_scan: 0,
      c2_communication: 0,
      data_exfiltration: 0,
      normal: 0,
    },
    lastAnalysisTime: Date.now(),
    mlStats: {
      mlDetections: 0,
      mlTrainingStatus: false,
      mlAlgorithmsUsed: ['Isolation Forest', 'K-Means', 'DBSCAN'],
    },
  };

  // ML Ensemble Detector
  private mlEnsemble: MLEnsembleDetector;
  private trainingBuffer: FlowFeatures[] = [];
  private readonly TRAINING_BUFFER_SIZE = 500;
  private isMLTrained = false;

  // Thresholds for anomaly detection
  private readonly THRESHOLDS = {
    ddos: {
      minFlowsToSameIP: 30,
      maxBytesPerPacket: 200,
      minPacketsPerSecond: 100,
      synFlagRatio: 0.7,
    },
    portScan: {
      minUniquePortsPerSource: 20,
      maxBytesPerFlow: 100,
      timeWindowMs: 60000,
      synFlagRequired: true,
    },
    c2: {
      regularBeaconInterval: true,
      regularBeaconTolerance: 5000, // ms
      minConnections: 3,
      suspiciousPorts: [8443, 4444, 6667, 1337],
      regularByteSize: true,
      byteSizeTolerance: 100,
    },
    dataExfiltration: {
      minBytesPerSecond: 100000,
      minDuration: 10,
      unusualPort: true,
    },
  };

  constructor() {
    this.mlEnsemble = new MLEnsembleDetector();
  }

  analyzeFlows(flows: FlowFeatures[]): AnomalyDetection[] {
    const newDetections: AnomalyDetection[] = [];
    this.stats.totalAnalyzed += flows.length;

    // ========================================================================
    // FASE 1: RULE-BASED DETECTION (threshold-based)
    // ========================================================================
    
    // Group flows by source IP for DDoS detection
    const flowsBySrc = this.groupFlowsBySource(flows);
    for (const [srcAddr, srcFlows] of flowsBySrc.entries()) {
      const ddosDetection = this.detectDDoS(srcFlows);
      if (ddosDetection.length > 0) {
        newDetections.push(...ddosDetection);
      }
    }

    // Group flows by source IP for port scan detection
    for (const [srcAddr, srcFlows] of flowsBySrc.entries()) {
      const portScanDetection = this.detectPortScan(srcFlows);
      if (portScanDetection) {
        newDetections.push(portScanDetection);
      }
    }

    // Group flows by source-destination pair for C2 detection
    const flowsByConnection = this.groupFlowsByConnection(flows);
    for (const [connection, connFlows] of flowsByConnection.entries()) {
      const c2Detection = this.detectC2Communication(connFlows);
      if (c2Detection) {
        newDetections.push(c2Detection);
      }
    }

    // Analyze individual flows for data exfiltration
    for (const flow of flows) {
      const exfilDetection = this.detectDataExfiltration(flow);
      if (exfilDetection) {
        newDetections.push(exfilDetection);
      }
    }

    // ========================================================================
    // FASE 2: ML-BASED DETECTION (Isolation Forest, K-Means, DBSCAN)
    // ========================================================================
    
    // Accumula traffico normale per training
    if (!this.isMLTrained) {
      const normalFlows = flows.filter(flow => {
        // Considera normale se non rilevato da rule-based
        return !newDetections.some(d => d.flowId === flow.flowId);
      });
      
      this.trainingBuffer.push(...normalFlows);
      
      // Quando abbiamo abbastanza dati, fai training
      if (this.trainingBuffer.length >= this.TRAINING_BUFFER_SIZE) {
        console.log(`ML Training started with ${this.trainingBuffer.length} normal flows...`);
        this.mlEnsemble.train(this.trainingBuffer);
        this.isMLTrained = true;
        this.stats.mlStats!.mlTrainingStatus = true;
        console.log('ML Training completed!');
      }
    }

    // Usa ML solo se già trained
    if (this.isMLTrained) {
      for (const flow of flows) {
        // Skip se già rilevato da rule-based
        if (newDetections.some(d => d.flowId === flow.flowId)) {
          continue;
        }

        const mlResult = this.mlEnsemble.predict(flow);
        
        // Se ML rileva anomalia con confidence sufficiente
        if (mlResult.isAnomaly && mlResult.confidence >= 0.5) {
          const mlDetection = this.createMLDetection(flow, mlResult);
          newDetections.push(mlDetection);
          this.stats.mlStats!.mlDetections++;
        }
      }
    }

    // Update statistics
    this.detections.push(...newDetections);
    this.stats.threatsDetected += newDetections.length;
    for (const detection of newDetections) {
      this.stats.threatsByType[detection.threatType]++;
    }
    this.stats.lastAnalysisTime = Date.now();

    return newDetections;
  }

  /**
   * Crea detection da risultato ML
   */
  private createMLDetection(
    flow: FlowFeatures,
    mlResult: MLDetectionResult
  ): AnomalyDetection {
    // Determina tipo minaccia basato su features
    let threatType: ThreatType = 'normal';
    let description = 'ML-based anomaly detected';

    // Euristica per classificare tipo minaccia
    if (flow.packetsPerSecond > 100 && flow.bytesPerPacket < 200) {
      threatType = 'ddos';
      description = `ML detected DDoS pattern: High PPS (${flow.packetsPerSecond.toFixed(0)}), small packets (${flow.bytesPerPacket.toFixed(0)}B). Algorithms: ${mlResult.method}`;
    } else if (flow.dstPortEntropy > 8) {
      threatType = 'port_scan';
      description = `ML detected port scanning: High port entropy (${flow.dstPortEntropy.toFixed(2)}). Algorithms: ${mlResult.method}`;
    } else if (flow.bytesPerSecond > 100000) {
      threatType = 'data_exfiltration';
      description = `ML detected data exfiltration: High bandwidth (${(flow.bytesPerSecond / 1024).toFixed(0)} KB/s). Algorithms: ${mlResult.method}`;
    } else {
      // Anomalia generica rilevata da ML
      description = `ML detected anomalous behavior using ${mlResult.method}. IF score: ${mlResult.scores.isolationForest.toFixed(3)}, K-Means dist: ${mlResult.scores.kMeans.toFixed(3)}, DBSCAN: ${mlResult.scores.dbscan}`;
    }

    return {
      flowId: flow.flowId,
      threatType,
      confidence: mlResult.confidence,
      description,
      srcAddr: flow.srcAddr,
      dstAddr: flow.dstAddr,
      srcPort: flow.srcPort,
      dstPort: flow.dstPort,
      timestamp: flow.timestamp,
      features: {
        packets: flow.packets,
        bytes: flow.bytes,
        duration: flow.duration,
        bytesPerSecond: flow.bytesPerSecond,
      },
      mlDetection: mlResult,
    };
  }

  private groupFlowsBySource(flows: FlowFeatures[]): Map<string, FlowFeatures[]> {
    const grouped = new Map<string, FlowFeatures[]>();
    for (const flow of flows) {
      if (!grouped.has(flow.srcAddr)) {
        grouped.set(flow.srcAddr, []);
      }
      grouped.get(flow.srcAddr)!.push(flow);
    }
    return grouped;
  }

  private groupFlowsByConnection(flows: FlowFeatures[]): Map<string, FlowFeatures[]> {
    const grouped = new Map<string, FlowFeatures[]>();
    for (const flow of flows) {
      const key = `${flow.srcAddr}:${flow.dstAddr}`;
      if (!grouped.has(key)) {
        grouped.set(key, []);
      }
      grouped.get(key)!.push(flow);
    }
    return grouped;
  }

  private detectDDoS(flows: FlowFeatures[]): AnomalyDetection[] {
    const detections: AnomalyDetection[] = [];
    
    // Group by destination IP
    const flowsByDst = new Map<string, FlowFeatures[]>();
    for (const flow of flows) {
      if (!flowsByDst.has(flow.dstAddr)) {
        flowsByDst.set(flow.dstAddr, []);
      }
      flowsByDst.get(flow.dstAddr)!.push(flow);
    }

    // Check each destination for DDoS pattern
    for (const [dstAddr, dstFlows] of flowsByDst.entries()) {
      if (dstFlows.length < this.THRESHOLDS.ddos.minFlowsToSameIP) continue;

      const avgBytesPerPacket = dstFlows.reduce((sum, f) => sum + f.bytesPerPacket, 0) / dstFlows.length;
      const avgPacketsPerSecond = dstFlows.reduce((sum, f) => sum + f.packetsPerSecond, 0) / dstFlows.length;
      
      // Check for SYN flood (TCP flag 2 = SYN)
      const synFlows = dstFlows.filter(f => f.protocol === 6 && (f.tcpFlags & 2) !== 0);
      const synRatio = synFlows.length / dstFlows.length;

      if (
        avgBytesPerPacket < this.THRESHOLDS.ddos.maxBytesPerPacket &&
        synRatio > this.THRESHOLDS.ddos.synFlagRatio
      ) {
        const representativeFlow = dstFlows[0];
        detections.push({
          flowId: representativeFlow.flowId,
          threatType: 'ddos',
          confidence: Math.min(0.95, 0.5 + (synRatio * 0.5)),
          description: `DDoS attack detected: ${dstFlows.length} flows from multiple sources targeting ${dstAddr}. High SYN flag ratio: ${(synRatio * 100).toFixed(1)}%`,
          srcAddr: 'multiple',
          dstAddr,
          srcPort: 0,
          dstPort: representativeFlow.dstPort,
          timestamp: representativeFlow.timestamp,
          features: {
            packets: dstFlows.reduce((sum, f) => sum + f.packets, 0),
            bytes: dstFlows.reduce((sum, f) => sum + f.bytes, 0),
            duration: Math.max(...dstFlows.map(f => f.duration)),
            bytesPerSecond: avgPacketsPerSecond * avgBytesPerPacket,
          },
        });
      }
    }

    return detections;
  }

  private detectPortScan(flows: FlowFeatures[]): AnomalyDetection | null {
    if (flows.length === 0) return null;

    const uniquePorts = new Set(flows.map(f => f.dstPort));
    const recentFlows = flows.filter(
      f => f.timestamp > Date.now() - this.THRESHOLDS.portScan.timeWindowMs
    );

    if (uniquePorts.size < this.THRESHOLDS.portScan.minUniquePortsPerSource) {
      return null;
    }

    // Check for small packet sizes (typical of SYN scans)
    const avgBytes = flows.reduce((sum, f) => sum + f.bytes, 0) / flows.length;
    const synFlows = flows.filter(f => f.protocol === 6 && (f.tcpFlags & 2) !== 0);

    if (avgBytes < this.THRESHOLDS.portScan.maxBytesPerFlow && synFlows.length > flows.length * 0.7) {
      const srcAddr = flows[0].srcAddr;
      const dstAddr = flows[0].dstAddr;
      
      return {
        flowId: flows[0].flowId,
        threatType: 'port_scan',
        confidence: Math.min(0.9, 0.4 + (uniquePorts.size / 100)),
        description: `Port scan detected from ${srcAddr} targeting ${dstAddr}. ${uniquePorts.size} unique ports scanned.`,
        srcAddr,
        dstAddr,
        srcPort: flows[0].srcPort,
        dstPort: 0,
        timestamp: flows[0].timestamp,
        features: {
          packets: flows.reduce((sum, f) => sum + f.packets, 0),
          bytes: flows.reduce((sum, f) => sum + f.bytes, 0),
          duration: Math.max(...flows.map(f => f.duration)),
          bytesPerSecond: 0,
        },
      };
    }

    return null;
  }

  private detectC2Communication(flows: FlowFeatures[]): AnomalyDetection | null {
    if (flows.length < this.THRESHOLDS.c2.minConnections) return null;

    const flow = flows[0];
    
    // Check for suspicious ports
    const isSuspiciousPort = this.THRESHOLDS.c2.suspiciousPorts.includes(flow.dstPort);
    
    // Check for regular beaconing pattern
    if (flows.length >= 3) {
      const intervals: number[] = [];
      for (let i = 1; i < flows.length; i++) {
        intervals.push(flows[i].timestamp - flows[i - 1].timestamp);
      }
      
      const avgInterval = intervals.reduce((a, b) => a + b, 0) / intervals.length;
      const intervalVariance = intervals.reduce((sum, interval) => {
        return sum + Math.pow(interval - avgInterval, 2);
      }, 0) / intervals.length;
      
      const isRegularBeacon = Math.sqrt(intervalVariance) < this.THRESHOLDS.c2.regularBeaconTolerance;
      
      // Check for consistent byte sizes
      const byteSizes = flows.map(f => f.bytes);
      const avgBytes = byteSizes.reduce((a, b) => a + b, 0) / byteSizes.length;
      const bytesVariance = byteSizes.reduce((sum, bytes) => {
        return sum + Math.pow(bytes - avgBytes, 2);
      }, 0) / byteSizes.length;
      
      const isRegularByteSize = Math.sqrt(bytesVariance) < this.THRESHOLDS.c2.byteSizeTolerance;

      if ((isRegularBeacon && isRegularByteSize) || isSuspiciousPort) {
        return {
          flowId: flow.flowId,
          threatType: 'c2_communication',
          confidence: 0.75 + (isRegularBeacon ? 0.1 : 0) + (isSuspiciousPort ? 0.1 : 0),
          description: `C2 communication detected: Regular beaconing from ${flow.srcAddr} to ${flow.dstAddr}:${flow.dstPort}. Interval: ${avgInterval.toFixed(0)}ms, ${flows.length} connections.`,
          srcAddr: flow.srcAddr,
          dstAddr: flow.dstAddr,
          srcPort: flow.srcPort,
          dstPort: flow.dstPort,
          timestamp: flow.timestamp,
          features: {
            packets: flows.reduce((sum, f) => sum + f.packets, 0),
            bytes: flows.reduce((sum, f) => sum + f.bytes, 0),
            duration: flows.reduce((sum, f) => sum + f.duration, 0),
            bytesPerSecond: avgBytes / (avgInterval / 1000),
          },
        };
      }
    }

    return null;
  }

  private detectDataExfiltration(flow: FlowFeatures): AnomalyDetection | null {
    // Large data transfer to unusual destination
    const isHighBandwidth = flow.bytesPerSecond > this.THRESHOLDS.dataExfiltration.minBytesPerSecond;
    const isLongDuration = flow.duration > this.THRESHOLDS.dataExfiltration.minDuration;
    
    // Check for non-standard ports (not 80, 443, 22)
    const standardPorts = [80, 443, 22, 21, 25, 53];
    const isUnusualPort = !standardPorts.includes(flow.dstPort);

    if (isHighBandwidth && isLongDuration && isUnusualPort) {
      return {
        flowId: flow.flowId,
        threatType: 'data_exfiltration',
        confidence: 0.70,
        description: `Potential data exfiltration: Large data transfer from ${flow.srcAddr} to ${flow.dstAddr}:${flow.dstPort}. ${(flow.bytes / 1024 / 1024).toFixed(2)} MB transferred.`,
        srcAddr: flow.srcAddr,
        dstAddr: flow.dstAddr,
        srcPort: flow.srcPort,
        dstPort: flow.dstPort,
        timestamp: flow.timestamp,
        features: {
          packets: flow.packets,
          bytes: flow.bytes,
          duration: flow.duration,
          bytesPerSecond: flow.bytesPerSecond,
        },
      };
    }

    return null;
  }

  getDetections(): AnomalyDetection[] {
    return [...this.detections];
  }

  getRecentDetections(count: number = 50): AnomalyDetection[] {
    return this.detections.slice(-count);
  }

  getStatistics(): DetectorStats {
    return { ...this.stats };
  }

  clear(): void {
    this.detections = [];
    this.stats = {
      totalAnalyzed: 0,
      threatsDetected: 0,
      threatsByType: {
        ddos: 0,
        port_scan: 0,
        c2_communication: 0,
        data_exfiltration: 0,
        normal: 0,
      },
      lastAnalysisTime: Date.now(),
      mlStats: {
        mlDetections: 0,
        mlTrainingStatus: this.isMLTrained,
        mlAlgorithmsUsed: ['Isolation Forest', 'K-Means', 'DBSCAN'],
      },
    };
  }

  /**
   * Forza re-training degli algoritmi ML
   */
  retrainML(normalFlows?: FlowFeatures[]): void {
    if (normalFlows && normalFlows.length >= this.TRAINING_BUFFER_SIZE) {
      console.log('Retraining ML algorithms...');
      this.mlEnsemble.train(normalFlows);
      this.isMLTrained = true;
      this.stats.mlStats!.mlTrainingStatus = true;
      console.log('ML Retraining completed!');
    } else {
      console.warn('Insufficient data for ML retraining');
    }
  }

  /**
   * Ottieni stato training ML
   */
  getMLTrainingStatus(): {
    isTrained: boolean;
    trainingBufferSize: number;
    requiredSize: number;
  } {
    return {
      isTrained: this.isMLTrained,
      trainingBufferSize: this.trainingBuffer.length,
      requiredSize: this.TRAINING_BUFFER_SIZE,
    };
  }
}