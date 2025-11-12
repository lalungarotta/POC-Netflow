# Documentazione Tecnica - Sistema di Rilevamento Minacce NetFlow

**Versione:** 2.0  
**Data:** Novembre 2024  
**Stato:** POC Completa con ML, MSSP e Remediation  

---

## Indice

1. [Panoramica Architetturale](#1-panoramica-architetturale)
2. [Stack Tecnologico](#2-stack-tecnologico)
3. [Architettura dei Componenti](#3-architettura-dei-componenti)
4. [Agent 1: NetFlow Simulator](#4-agent-1-netflow-simulator)
5. [Agent 2: NetFlow Collector](#5-agent-2-netflow-collector)
6. [Agent 3: ML Anomaly Detector](#6-agent-3-ml-anomaly-detector)
7. [Agent 4: Threat Logger](#7-agent-4-threat-logger)
8. [Agent 5: Remediation Manager](#8-agent-5-remediation-manager)
9. [System Orchestrator](#9-system-orchestrator)
10. [Shared System Manager](#10-shared-system-manager)
11. [Frontend Dashboard](#11-frontend-dashboard)
12. [Flusso Dati End-to-End](#12-flusso-dati-end-to-end)
13. [Algoritmi di Machine Learning](#13-algoritmi-di-machine-learning)
14. [Performance e Scalabilità](#14-performance-e-scalabilità)
15. [Configurazione Avanzata](#15-configurazione-avanzata)

---

## 1. Panoramica Architetturale

### 1.1 Design Pattern

Il sistema implementa un'**architettura a pipeline** basata su 4 agenti specializzati che operano in sequenza, **potenziata da algoritmi di Machine Learning avanzati**, **sistema di remediation integrato** e **singleton pattern per persistenza globale**.

```
┌─────────────────┐
│ Network Traffic │
└────────┬────────┘
         │
         ▼
┌─────────────────────────────────────────────────────────────┐
│                    NetFlow Simulator                         │
│  Genera pacchetti NetFlow v5 simulando traffico normale     │
│  e pattern di attacco (DDoS, Port Scan, C2, Exfiltration)  │
└────────┬────────────────────────────────────────────────────┘
         │ NetFlow Packets
         ▼
┌─────────────────────────────────────────────────────────────┐
│                    NetFlow Collector                         │
│  Parsing pacchetti, feature engineering, aggregazione dati  │
└────────┬────────────────────────────────────────────────────┘
         │ Flow Features Array
         ▼
┌─────────────────────────────────────────────────────────────┐
│                   ML Anomaly Detector                        │
│  FASE 1: Rule-based (threshold)                             │
│  FASE 2: ML-based (Isolation Forest, K-Means, DBSCAN) 🧠   │
└────────┬────────────────────────────────────────────────────┘
         │ Anomaly Detections
         ▼
┌─────────────────────────────────────────────────────────────┐
│                     Threat Logger                            │
│  Logging strutturato, classificazione severità, export      │
└────────┬────────────────────────────────────────────────────┘
         │
         ▼
┌─────────────────────────────────────────────────────────────┐
│              Remediation Manager ⭐ NUOVO                    │
│  Database azioni correttive con comandi tecnici             │
└────────┬────────────────────────────────────────────────────┘
         │
         ▼
┌─────────────────┐
│ Logs & Reports  │
│ + Remediation   │
└─────────────────┘
```

### 1.2 Principi Architetturali

- **Separation of Concerns**: Ogni agente ha una responsabilità singola e ben definita
- **Modularity**: Gli agenti sono indipendenti e possono essere testati/sostituiti separatamente
- **Pipeline Processing**: I dati fluiscono unidirezionalmente attraverso la pipeline
- **Real-time Processing**: Elaborazione continua con latenza minima (< 2 secondi)
- **Stateful Agents**: Ogni agente mantiene il proprio stato interno e statistiche
- **Singleton Pattern**: Sistema condiviso globalmente per persistenza tra navigazioni
- **Remediation-Driven**: Ogni minaccia include azioni correttive dettagliate

---

## 2. Stack Tecnologico

### 2.1 Frontend

| Tecnologia | Versione | Utilizzo |
|------------|----------|----------|
| **Next.js** | 15.x | Framework React con App Router |
| **React** | 19.x | Libreria UI componenti |
| **TypeScript** | 5.x | Type safety e developer experience |
| **Tailwind CSS** | 4.x | Styling e design system |
| **shadcn/ui** | Latest | Componenti UI pre-costruiti |
| **Lucide React** | Latest | Iconografia |

### 2.2 Backend/Processing

| Componente | Implementazione | Note |
|------------|-----------------|------|
| **NetFlow Parser** | TypeScript nativo | Parsing NetFlow v5 format |
| **Feature Engineering** | TypeScript/Math.js | Calcolo metriche statistiche |
| **ML Algorithms** | Threshold-based detection | Algoritmi statistici custom |
| **Data Storage** | In-memory (array/map) | POC - no database |
| **Remediation DB** | In-memory object | Database azioni correttive |
| **Singleton Manager** | TypeScript class | Sistema condiviso globale |

### 2.3 Export & Formato Dati

- **CSV**: Dataset per training ML esterni
- **TXT**: Log leggibili umani
- **JSON**: Strutture dati per integrazione API

---

## 3. Architettura dei Componenti

### 3.1 Struttura File Sistema

```
src/
├── lib/
│   ├── netflow-simulator.ts          # Agent 1: Simulazione traffico
│   ├── netflow-collector.ts          # Agent 2: Raccolta e parsing
│   ├── ml-anomaly-detector.ts        # Agent 3: Rilevamento anomalie
│   ├── threat-logger.ts              # Agent 4: Logging minacce
│   ├── remediation-actions.ts        # Agent 5: Database remediation ⭐ NUOVO
│   ├── shared-netflow-system.ts      # Singleton manager ⭐ NUOVO
│   └── netflow-system.ts             # Orchestratore sistema
├── components/
│   ├── NetFlowDashboard.tsx          # Dashboard principale con Vista MSSP
│   └── ui/                           # Componenti UI base
└── app/
    └── page.tsx                      # Entry point applicazione
```

**⚠️ NOTA IMPORTANTE**: La Vista MSSP è **integrata nella dashboard principale** come tab, non come pagina separata. Il file `/mssp/page.tsx` è stato eliminato nella v2.0.

### 3.2 Dipendenze tra Componenti

```
SharedNetFlowSystemManager (Singleton)
    ├── NetFlowSystem (Orchestrator)
    │   ├── NetFlowSimulator
    │   ├── NetFlowCollector
    │   ├── MLAnomalyDetector
    │   └── ThreatLogger
    └── RemediationManager

NetFlowDashboard (Single Component)
    ├── ThreatsTab
    ├── MSSPTab ⭐ (Integrated, not separate page)
    │   ├── PMI List
    │   ├── Threat Details
    │   └── RemediationPanel
    ├── StatisticsTab
    ├── ArchitectureTab
    └── ExportTab
    
    Uses: SharedNetFlowSystemManager via useRef
```

---

## 4. Agent 1: NetFlow Simulator

### 4.1 Responsabilità

Generare pacchetti NetFlow v5 realistici che simulano:
- Traffico di rete normale (HTTP, HTTPS, DNS, SSH, SMTP)
- Pattern di attacco (DDoS, Port Scan, C2 Communication, Data Exfiltration)

### 4.2 Strutture Dati

#### NetFlow v5 Header

```typescript
interface NetFlowV5Header {
  version: number;          // Sempre 5 (NetFlow v5)
  count: number;            // Numero di record nel packet
  sysUptime: number;        // Millisecondi da boot del router
  unixSecs: number;         // Timestamp Unix (secondi)
  unixNsecs: number;        // Nanosecondi (parte frazionaria)
  flowSequence: number;     // Numero sequenziale pacchetto
  engineType: number;       // Tipo routing engine (0 per POC)
  engineId: number;         // ID routing engine (0 per POC)
  samplingInterval: number; // Sample rate (0 = no sampling)
}
```

#### NetFlow v5 Record

```typescript
interface NetFlowV5Record {
  srcAddr: string;    // IP sorgente (es: "192.168.1.100")
  dstAddr: string;    // IP destinazione
  nextHop: string;    // Next hop router IP
  input: number;      // SNMP index interfaccia input
  output: number;     // SNMP index interfaccia output
  packets: number;    // Numero pacchetti nel flusso
  bytes: number;      // Numero bytes totali
  first: number;      // Timestamp primo pacchetto (ms)
  last: number;       // Timestamp ultimo pacchetto (ms)
  srcPort: number;    // Porta TCP/UDP sorgente
  dstPort: number;    // Porta TCP/UDP destinazione
  pad1: number;       // Padding (sempre 0)
  tcpFlags: number;   // Flags TCP cumulativi (bitmask)
  protocol: number;   // IP protocol (6=TCP, 17=UDP, 1=ICMP)
  tos: number;        // Type of Service
  srcAs: number;      // AS number sorgente
  dstAs: number;      // AS number destinazione
  srcMask: number;    // Source subnet mask bits
  dstMask: number;    // Destination subnet mask bits
  pad2: number;       // Padding (sempre 0)
}
```

### 4.3 Pattern di Traffico Implementati

#### Traffico Normale (85% del volume)

```typescript
const NORMAL_TRAFFIC_PATTERNS = [
  { 
    protocol: 6,        // TCP
    dstPort: 80,        // HTTP
    avgBytes: 5000,     // ~5KB per richiesta
    avgPackets: 50      // ~50 pacchetti
  },
  { 
    protocol: 6,        // TCP
    dstPort: 443,       // HTTPS
    avgBytes: 8000,     // ~8KB (encrypted overhead)
    avgPackets: 60 
  },
  { 
    protocol: 17,       // UDP
    dstPort: 53,        // DNS
    avgBytes: 200,      // Query/response piccole
    avgPackets: 2 
  },
  { 
    protocol: 6,        // TCP
    dstPort: 22,        // SSH
    avgBytes: 1500,     // Sessione interattiva
    avgPackets: 20 
  },
  { 
    protocol: 6,        // TCP
    dstPort: 25,        // SMTP
    avgBytes: 3000,     // Email medio
    avgPackets: 15 
  }
];
```

#### Pattern DDoS Attack (3% probabilità)

**Caratteristiche**:
- 50-100 flussi per packet
- Tutti verso stesso IP destinazione
- TCP SYN flag (valore 2)
- Pacchetti molto piccoli (60-150 bytes)
- IP sorgenti casuali (IP spoofing)

```typescript
function generateDDoSFlow(targetIP: string): NetFlowV5Record {
  return {
    srcAddr: randomIP(),          // IP sorgente casuale
    dstAddr: targetIP,            // Target fisso
    packets: 1,                   // Singolo SYN packet
    bytes: randomInRange(60, 150), // Molto piccolo
    tcpFlags: 2,                  // SYN flag
    protocol: 6,                  // TCP
    dstPort: 80,                  // Tipicamente HTTP
    // ... altri campi
  };
}
```

#### Pattern Port Scan (3% probabilità)

**Caratteristiche**:
- 30-50 flussi per packet
- Stesso IP sorgente
- Porte destinazione molto diverse
- TCP SYN flag
- Pacchetti minimali (60 bytes)

```typescript
function generatePortScanFlow(scannerIP: string): NetFlowV5Record {
  return {
    srcAddr: scannerIP,           // Scanner fisso
    dstAddr: targetIP,            // Target da scansionare
    srcPort: randomInRange(1024, 65535),
    dstPort: randomInRange(1, 65535), // Porte casuali
    packets: 1,
    bytes: 60,                    // SYN packet minimo
    tcpFlags: 2,                  // SYN flag
    protocol: 6,
    // ... altri campi
  };
}
```

#### Pattern C2 Communication (2% probabilità)

**Caratteristiche**:
- Beaconing regolare (intervalli fissi)
- Porta sospetta (8443, 4444, 6667, 1337)
- Dimensione payload costante
- Connessioni ripetute tra stessi IP

```typescript
function generateC2Flow(botIP: string, c2ServerIP: string): NetFlowV5Record {
  return {
    srcAddr: botIP,               // Bot compromesso
    dstAddr: c2ServerIP,          // Server C2
    dstPort: 8443,                // Porta sospetta
    packets: randomInRange(8, 15),
    bytes: randomInRange(400, 600), // Dimensione consistente
    tcpFlags: 24,                 // ACK+PSH (dati in transito)
    protocol: 6,
    duration: randomInRange(5000, 15000), // Connessione breve
    // ... altri campi
  };
}
```

### 4.4 Metodi Pubblici

```typescript
class NetFlowSimulator {
  // Genera singolo packet NetFlow
  generatePacket(attackType?: 'ddos' | 'portscan' | 'c2' | null): NetFlowPacket
  
  // Genera stream di packet per durata specificata
  generateTrafficStream(durationSeconds: number = 60): NetFlowPacket[]
}
```

### 4.5 Configurazione

```typescript
// IP predefiniti per attacchi simulati
private ddosTargetIP = "192.168.1.100";
private c2ServerIP = "203.0.113.50";
private scannerIP = "10.0.0.50";
private botIP = "192.168.1.150";
```

---

## 5. Agent 2: NetFlow Collector

### 5.1 Responsabilità

- Ricevere e parsare pacchetti NetFlow
- Estrarre features per Machine Learning
- Calcolare metriche statistiche e comportamentali
- Aggregare dati e generare dataset CSV

### 5.2 Feature Engineering

Il Collector trasforma ogni NetFlow record in un vettore di **19 features** per l'analisi ML.

#### Features Base (dai record NetFlow)

```typescript
interface FlowFeatures {
  // Identificativi
  flowId: string;           // ID univoco flusso
  timestamp: number;        // Timestamp raccolta
  
  // Campi NetFlow originali
  srcAddr: string;          // IP sorgente
  dstAddr: string;          // IP destinazione
  srcPort: number;          // Porta sorgente
  dstPort: number;          // Porta destinazione
  protocol: number;         // Protocollo IP (6=TCP, 17=UDP)
  packets: number;          // Numero pacchetti
  bytes: number;            // Bytes totali
  duration: number;         // Durata flusso (secondi)
  tcpFlags: number;         // TCP flags cumulativi
  tos: number;              // Type of Service
  
  // ... features derivate e comportamentali
}
```

#### Features Derivate (calcolate)

```typescript
// Calcolo durante extractFeatures()
const duration = record.last - record.first;
const durationSeconds = duration / 1000;

// Metriche di rate
bytesPerPacket = packets > 0 ? bytes / packets : 0;
packetsPerSecond = durationSeconds > 0 ? packets / durationSeconds : 0;
bytesPerSecond = durationSeconds > 0 ? bytes / durationSeconds : 0;
flowDurationMs = duration;
```

#### Features Comportamentali (aggregate)

```typescript
// Frequenza IP (contatore globale)
srcAddrFrequency: number;  // Quante volte appare questo IP source
dstAddrFrequency: number;  // Quante volte appare questo IP dest

// Entropia porte (Shannon entropy)
srcPortEntropy: number;    // Entropia porte sorgente
dstPortEntropy: number;    // Entropia porte destinazione
```

### 5.3 Calcolo Entropia di Shannon

L'entropia misura la "casualità" delle porte utilizzate:

```typescript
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
```

**Formula**:
```
H(X) = -Σ P(xi) * log2(P(xi))

Dove:
- P(xi) = frequenza relativa della porta i
- H(X) = entropia (bit)
```

**Interpretazione**:
- **Alta entropia** (es: 8-12 bit): Molte porte diverse → possibile port scan
- **Bassa entropia** (es: 1-3 bit): Poche porte → traffico normale

### 5.4 Statistiche Aggregate

```typescript
interface CollectorStats {
  totalFlows: number;              // Flussi totali raccolti
  totalPackets: number;            // Pacchetti totali
  totalBytes: number;              // Bytes totali
  uniqueSrcIPs: number;            // IP sorgente unici
  uniqueDstIPs: number;            // IP destinazione unici
  protocolDistribution: Record<number, number>; // Protocollo → count
  lastUpdateTime: number;          // Timestamp ultimo update
}
```

### 5.5 Export CSV per ML

Il metodo `exportToCSV()` genera un dataset in formato CSV standard per training ML:

```csv
flowId,timestamp,srcAddr,dstAddr,srcPort,dstPort,protocol,packets,bytes,duration,bytesPerPacket,packetsPerSecond,bytesPerSecond,tcpFlags,tos,srcAddrFrequency,dstAddrFrequency,srcPortEntropy,dstPortEntropy
flow_0,1699876543210,192.168.1.50,8.8.8.8,54321,53,17,2,200,0.1,100.00,20.00,2000.00,0,0,1,1,0.0000,0.0000
flow_1,1699876543310,192.168.1.51,93.184.216.34,54322,443,6,60,8000,2.5,133.33,24.00,3200.00,24,0,1,1,0.5000,0.5000
```

**Utilizzo**:
- Importabile in Python/pandas con `pd.read_csv()`
- Compatible con scikit-learn, TensorFlow, PyTorch
- Pronto per feature scaling, normalization, training

### 5.6 Metodi Pubblici

```typescript
class NetFlowCollector {
  // Raccoglie packet e ritorna features estratte
  collectPacket(packet: NetFlowPacket): FlowFeatures[]
  
  // Ottiene statistiche aggregate
  getStatistics(): CollectorStats
  
  // Ottiene tutti i flussi raccolti
  getAllFlows(): FlowFeatures[]
  
  // Ottiene N flussi più recenti
  getRecentFlows(count: number = 100): FlowFeatures[]
  
  // Esporta dataset in formato CSV
  exportToCSV(): string
  
  // Reset stato interno
  clear(): void
}
```

---

## 6. Agent 3: ML Anomaly Detector

### 6.1 Responsabilità

Rilevare anomalie nel traffico usando **approccio ibrido a 2 fasi**:
- **Fase 1**: Algoritmi threshold-based (rule-based)
- **Fase 2**: Algoritmi ML avanzati (Isolation Forest, K-Means, DBSCAN)

**Input**: Array di Flow Features  
**Output**: Array di Anomaly Detections

### 6.2 Architettura Ibrida

#### Fase 1: Rule-Based Detection

**Attivazione**: Sempre attiva fin dall'avvio  
**Algoritmi**: Threshold-based statistical analysis  
**Vantaggi**: Zero training time, alta precisione su pattern noti

#### Fase 2: ML-Based Detection

**Attivazione**: Dopo accumulo di 500+ flussi normali  
**Algoritmi**: Isolation Forest, K-Means, DBSCAN  
**Vantaggi**: Rileva anomalie sconosciute (zero-day)

### 6.3 Implementazione Algoritmi ML

Il file `src/lib/ml-algorithms.ts` contiene l'implementazione completa di:

#### 6.3.1 Isolation Forest

**Classe**: `Isolation Forest`

**Parametri Costruttore**:
```typescript
constructor(
  numTrees: number = 100,      // Numero alberi nella forest
  sampleSize: number = 256,    // Dimensione sample per albero
  threshold: number = 0.6      // Soglia anomaly score
)
```

**Metodi Principali**:

**`train(features: number[][]): void`**
- Costruisce `numTrees` alberi di isolamento
- Per ogni albero:
  1. Sample casuale di `sampleSize` punti
  2. Costruzione ricorsiva albero binario con split casuali
  3. Profondità max = `log2(sampleSize)`

**`predict(features: number[][]): number[]`**
- Calcola anomaly score per ogni punto
- Formula: `score = 2^(-avgPathLength / c)`
- Dove: `c = expectedPathLength(sampleSize)`
- Output: Array di score [0.0, 1.0]

**`isAnomaly(score: number): boolean`**
- Ritorna `true` se `score > threshold`

**Complessità**:
- Training: O(numTrees × sampleSize × log(sampleSize))
- Prediction: O(numTrees × log(sampleSize))

#### 6.3.2 K-Means Clustering

**Classe**: `KMeansClustering`

**Parametri Costruttore**:
```typescript
constructor(
  k: number = 5,              // Numero cluster
  threshold: number = 2.5     // Soglia distanza per anomalia
)
```

**Metodi Principali**:

**`train(features: number[][]): void`**
- Esegue K-Means clustering usando libreria `ml-kmeans`
- Inizializzazione: k-means++ (ottimizzata)
- Max iterazioni: 100
- Salva centroidi e dimensioni cluster

**`predict(features: number[][]): number[]`**
- Calcola distanza euclidea da cluster più vicino
- Formula: `d = sqrt(Σ(xi - ci)²)`
- Output: Array di distanze

**`isAnomaly(distance: number): boolean`**
- Ritorna `true` se `distance > threshold`

**Complessità**:
- Training: O(k × n × d × iterations) dove d = num features
- Prediction: O(k × d)

#### 6.3.3 DBSCAN Clustering

**Classe**: `DBSCANClustering`

**Parametri Costruttore**:
```typescript
constructor(
  epsilon: number = 0.5,      // Raggio vicinato
  minPoints: number = 5       // Min punti per cluster
)
```

**Metodi Principali**:

**`train(features: number[][]): void`**
- Esegue DBSCAN usando libreria `density-clustering`
- Identifica cluster densi e noise points
- Punti non in nessun cluster = noise (anomalie)

**`predict(features: number[][]): boolean[]`**
- Verifica se punto è noise
- Output: Array di boolean (true = anomaly)

**Complessità**:
- Training: O(n²) nel caso peggiore
- Prediction: O(1) per punti già nel training set

### 6.4 ML Ensemble Detector

**Classe**: `MLEnsembleDetector`

**Responsabilità**: Combina i 3 algoritmi ML con voting ensemble

#### 6.4.1 Training

**Metodo**: `train(normalFlows: FlowFeatures[]): void`

**Processo**:
```
1. Valida: richiede min 100 flussi normali
2. Estrae 15 features numeriche per ogni flusso
3. Normalizza features (z-score normalization)
4. Salva parametri normalizzazione (mean, std)
5. Training Isolation Forest (~200ms)
6. Training K-Means (~150ms)
7. Training DBSCAN (~100ms)
8. Set isTrained = true
```

**Features Estratte** (15 dimensioni):
```typescript
[
  packets,           // Numero pacchetti
  bytes,             // Bytes totali
  duration,          // Durata flusso (s)
  bytesPerPacket,    // bytes / packets
  packetsPerSecond,  // packets / duration
  bytesPerSecond,    // bytes / duration
  srcPort,           // Porta sorgente
  dstPort,           // Porta destinazione
  protocol,          // Protocollo (6=TCP, 17=UDP)
  tcpFlags,          // TCP flags
  srcAddrFrequency,  // Frequenza IP source
  dstAddrFrequency,  // Frequenza IP dest
  srcPortEntropy,    // Entropia porte source
  dstPortEntropy,    // Entropia porte dest
  flowDurationMs,    // Durata in ms
]
```

**Normalizzazione Z-Score**:
```
normalized_value = (value - mean) / std_dev
```

#### 6.4.2 Prediction

**Metodo**: `predict(flow: FlowFeatures): MLDetectionResult`

**Processo**:
```
1. Estrai 15 features dal flusso
2. Normalizza con parametri salvati
3. Isolation Forest prediction → score [0, 1]
4. K-Means prediction → distance
5. DBSCAN prediction → boolean
6. Voting ensemble:
   - IF anomaly if score > 0.6
   - K-Means anomaly if distance > 2.5
   - DBSCAN anomaly if noise
7. Count votes (0-3)
8. isAnomaly = votes ≥ 2
9. confidence = votes / 3
```

**Output**:
```typescript
interface MLDetectionResult {
  isAnomaly: boolean;        // true se ≥2 algoritmi concordano
  confidence: number;        // votes / 3 (0.0, 0.33, 0.67, 1.0)
  scores: {
    isolationForest: number; // Anomaly score
    kMeans: number;          // Distance da cluster
    dbscan: boolean;         // Is noise
  };
  method: string;            // 'isolation_forest' | 'kmeans' | 'dbscan' | 'ensemble'
}
```

### 6.5 Integrazione in MLAnomalyDetector

Il detector principale integra ML in 2 fasi:

```typescript
analyzeFlows(flows: FlowFeatures[]): AnomalyDetection[] {
  const detections = [];
  
  // ==========================================
  // FASE 1: RULE-BASED (sempre attiva)
  // ==========================================
  detections.push(...detectDDoS(flows));
  detections.push(...detectPortScan(flows));
  detections.push(...detectC2Communication(flows));
  detections.push(...detectDataExfiltration(flows));
  
  // ==========================================
  // FASE 2: ML-BASED (dopo training)
  // ==========================================
  
  // Training automatico
  if (!isMLTrained) {
    const normalFlows = flows.filter(f => 
      !detections.some(d => d.flowId === f.flowId)
    );
    trainingBuffer.push(...normalFlows);
    
    if (trainingBuffer.length >= 500) {
      mlEnsemble.train(trainingBuffer);
      isMLTrained = true;
    }
  }
  
  // Detection ML
  if (isMLTrained) {
    for (const flow of flows) {
      // Skip se già rilevato da rule-based
      if (detections.some(d => d.flowId === flow.flowId)) {
        continue;
      }
      
      const mlResult = mlEnsemble.predict(flow);
      
      if (mlResult.isAnomaly && mlResult.confidence >= 0.5) {
        detections.push(createMLDetection(flow, mlResult));
      }
    }
  }
  
  return detections;
}
```

### 6.6 Classificazione Threat Type da ML

**Metodo**: `createMLDetection(flow, mlResult): AnomalyDetection`

**Euristica di Classificazione**:

```typescript
// DDoS pattern
if (packetsPerSecond > 100 AND bytesPerPacket < 200):
  threatType = 'ddos'
  
// Port scan pattern
else if (dstPortEntropy > 8):
  threatType = 'port_scan'
  
// Data exfiltration pattern
else if (bytesPerSecond > 100000):
  threatType = 'data_exfiltration'
  
// Generic anomaly
else:
  threatType basato su features dominanti
```

### 6.7 Statistiche ML

**Struttura**:
```typescript
mlStats: {
  mlDetections: number,          // Contatore detection via ML
  mlTrainingStatus: boolean,     // true se training completato
  mlAlgorithmsUsed: string[],    // ['Isolation Forest', 'K-Means', 'DBSCAN']
}
```

**Accesso**:
```typescript
const stats = detector.getStatistics();
console.log(stats.mlStats);

const trainingStatus = detector.getMLTrainingStatus();
// {
//   isTrained: boolean,
//   trainingBufferSize: number,
//   requiredSize: 500
// }
```

---

## 7. Agent 4: Threat Logger

### 7.1 Responsabilità

- Loggare le anomalie rilevate in formato strutturato
- Classificare severità delle minacce
- Suggerire azioni correttive
- Esportare report in formato TXT/JSON

### 7.2 Struttura Log

```typescript
interface ThreatLog {
  logId: string;              // "LOG_000001"
  timestamp: number;          // Unix timestamp (ms)
  dateTime: string;           // Formato locale leggibile
  threatType: ThreatType;     // Tipo minaccia
  severity: Severity;         // low/medium/high/critical
  confidence: number;         // [0.0, 1.0]
  description: string;        // Descrizione dettagliata
  sourceIP: string;
  destinationIP: string;
  sourcePort: number;
  destinationPort: number;
  protocol: string;           // "TCP" | "UDP" | "ICMP"
  packets: number;
  bytes: number;
  duration: number;
  actionTaken: string;        // Azione suggerita
}

type Severity = 'low' | 'medium' | 'high' | 'critical';
```

### 7.3 Classificazione Severità

```typescript
private determineSeverity(detection: AnomalyDetection): Severity {
  const { threatType, confidence } = detection;
  
  // Critical: DDoS o C2 con alta confidence
  if ((threatType === 'ddos' || threatType === 'c2_communication') 
      && confidence > 0.8) {
    return 'critical';
  }
  
  // High: Exfiltration o confidence alta
  if (threatType === 'data_exfiltration' 
      || (threatType === 'port_scan' && confidence > 0.7)) {
    return 'high';
  }
  
  // Medium: Confidence moderata
  if (confidence > 0.7) {
    return 'medium';
  }
  
  // Low: Confidence bassa
  return 'low';
}
```

### 7.4 Azioni Correttive

```typescript
private determineAction(threatType: ThreatType, severity: Severity): string {
  const actionMap: Record<string, string> = {
    'ddos-critical': 'Block source IPs immediately, Enable rate limiting',
    'ddos-high': 'Monitor closely, Prepare mitigation procedures',
    'port_scan-high': 'Block source IP temporarily, Log and monitor',
    'port_scan-medium': 'Log and monitor source IP',
    'c2_communication-critical': 'Isolate infected host immediately, Block C2 server',
    'c2_communication-high': 'Investigate source host, Consider blocking C2 server',
    'data_exfiltration-high': 'Block connection immediately, Investigate source',
    'data_exfiltration-medium': 'Monitor connection, Alert security team',
  };
  
  const key = `${threatType}-${severity}`;
  return actionMap[key] || 'Review and investigate manually';
}
```

### 7.5 Export Formato TXT

```text
=== NETFLOW THREAT DETECTION LOG ===
Generated: 2024-11-10T14:23:45.123Z
Total Threats: 15

────────────────────────────────────────────────────────────────

[LOG_000001] 2024-11-10 14:23:12
THREAT: ddos (CRITICAL)
Confidence: 92.5%
Description: DDoS attack detected: 85 flows from multiple sources targeting 192.168.1.100. High SYN flag ratio: 92.5%
Source: multiple:0
Destination: 192.168.1.100:80
Protocol: TCP
Packets: 850 | Bytes: 51000 | Duration: 5.2s
Action: Block source IPs immediately, Enable rate limiting

────────────────────────────────────────────────────────────────
...
```

### 7.6 Export Formato JSON

```json
{
  "metadata": {
    "generated": "2024-11-10T14:23:45.123Z",
    "totalThreats": 15,
    "exportFormat": "json",
    "version": "1.0"
  },
  "threats": [
    {
      "logId": "LOG_000001",
      "timestamp": 1699876992000,
      "dateTime": "2024-11-10 14:23:12",
      "threatType": "ddos",
      "severity": "critical",
      "confidence": 0.925,
      "description": "DDoS attack detected: 85 flows...",
      "sourceIP": "multiple",
      "destinationIP": "192.168.1.100",
      "sourcePort": 0,
      "destinationPort": 80,
      "protocol": "TCP",
      "packets": 850,
      "bytes": 51000,
      "duration": 5.2,
      "actionTaken": "Block source IPs immediately..."
    }
  ]
}
```

---

## 8. Agent 5: Remediation Manager ⭐ NUOVO

### 8.1 Responsabilità

Fornire azioni correttive dettagliate e strutturate per ogni tipo di minaccia rilevata, inclusi:
- Azioni immediate (priorità CRITICAL/HIGH)
- Azioni follow-up (indagini, policy updates)
- Misure preventive (best practices)
- Comandi tecnici pronti all'uso

### 8.2 File

**Percorso**: `src/lib/remediation-actions.ts`

### 8.3 Strutture Dati

#### RemediationAction

```typescript
interface RemediationAction {
  priority: 'immediate' | 'high' | 'medium' | 'low';
  category: 'network' | 'endpoint' | 'monitoring' | 'investigation';
  action: string;              // Titolo azione (es: "Blocca IP Sorgente")
  description: string;         // Descrizione dettagliata
  technicalDetails?: string;   // Comando Linux/firewall da eseguire
}
```

**Categorie**:
- **network**: Azioni su firewall, router, switch
- **endpoint**: Azioni su host compromesso
- **monitoring**: Intensificazione monitoring
- **investigation**: Analisi forensics, threat hunting

**Priorità**:
- **immediate**: Eseguire immediatamente (< 5 min)
- **high**: Urgente (< 1 ora)
- **medium**: Normale (< 24 ore)
- **low**: Best effort

#### ThreatRemediation

```typescript
interface ThreatRemediation {
  threatType: ThreatType;
  summary: string;                      // Descrizione sintetica minaccia
  immediateActions: RemediationAction[]; // Azioni priorità massima
  followUpActions: RemediationAction[];  // Azioni post-mitigation
  preventionMeasures: string[];          // Checklist prevention
  riskLevel: 'critical' | 'high' | 'medium' | 'low';
}
```

### 8.4 Database Azioni per Tipo Minaccia

#### DDoS Attack

```typescript
ddos: {
  threatType: 'ddos',
  summary: 'Attacco DDoS rilevato: traffico anomalo da molteplici sorgenti verso uno o più target.',
  riskLevel: 'critical',
  immediateActions: [
    {
      priority: 'immediate',
      category: 'network',
      action: 'Attiva Rate Limiting',
      description: 'Implementare rate limiting sul firewall/router per limitare il numero di connessioni per IP sorgente',
      technicalDetails: 'iptables -A INPUT -p tcp --dport 80 -m limit --limit 25/minute --limit-burst 100 -j ACCEPT',
    },
    {
      priority: 'immediate',
      category: 'network',
      action: 'Blocca IP Sorgenti Malevoli',
      description: 'Aggiungere regole di blocco per gli IP identificati come fonti di attacco',
      technicalDetails: 'iptables -A INPUT -s <MALICIOUS_IP> -j DROP',
    },
    {
      priority: 'immediate',
      category: 'network',
      action: 'Attiva DDoS Mitigation Service',
      description: 'Se disponibile, attivare servizio di mitigazione DDoS (es. Cloudflare, AWS Shield)',
      technicalDetails: 'Reindirizzare il traffico attraverso servizio di scrubbing',
    },
    // ... altre azioni
  ],
  followUpActions: [
    {
      priority: 'high',
      category: 'investigation',
      action: 'Analisi Forensics',
      description: 'Analizzare i log per identificare pattern di attacco e vettori utilizzati',
    },
    // ... altre azioni
  ],
  preventionMeasures: [
    'Implementare firewall con capacità anti-DDoS',
    'Utilizzare CDN e load balancer per distribuire il carico',
    'Configurare blackhole routing per traffico malevolo',
    'Implementare CAPTCHA su servizi web critici',
    'Mantenere capacità di bandwidth overhead (over-provisioning)',
  ],
}
```

#### Port Scan

```typescript
port_scan: {
  threatType: 'port_scan',
  summary: 'Port scanning rilevato: ricognizione attiva della rete in corso.',
  riskLevel: 'high',
  immediateActions: [
    {
      priority: 'immediate',
      category: 'network',
      action: 'Blocca IP Sorgente',
      description: 'Bloccare immediatamente l\'IP che sta eseguendo la scansione delle porte',
      technicalDetails: 'iptables -A INPUT -s <SCANNER_IP> -j DROP',
    },
    // ... altre azioni
  ],
  preventionMeasures: [
    'Implementare IDS/IPS per rilevare scan automaticamente',
    'Configurare port knocking per servizi critici',
    'Utilizzare fail2ban per blocco automatico dopo tentativi ripetuti',
    'Implementare honeypot per rilevare e tracciare attaccanti',
  ],
}
```

#### C2 Communication

```typescript
c2_communication: {
  threatType: 'c2_communication',
  summary: 'Comunicazione C2 (Command & Control) rilevata: possibile host compromesso.',
  riskLevel: 'critical',
  immediateActions: [
    {
      priority: 'immediate',
      category: 'network',
      action: 'Isola Host Compromesso',
      description: 'Isolare immediatamente l\'host dalla rete per prevenire lateral movement',
      technicalDetails: 'Spostare l\'host in VLAN di quarantena o disconnettere fisicamente',
    },
    {
      priority: 'immediate',
      category: 'network',
      action: 'Blocca Server C2',
      description: 'Bloccare la comunicazione verso il server C2 identificato',
      technicalDetails: 'iptables -A OUTPUT -d <C2_SERVER_IP> -j DROP',
    },
    {
      priority: 'immediate',
      category: 'endpoint',
      action: 'Acquisizione Memory Dump',
      description: 'Catturare dump della memoria per analisi forensics prima dello spegnimento',
    },
    // ... altre azioni
  ],
  preventionMeasures: [
    'Implementare EDR (Endpoint Detection and Response)',
    'Configurare DNS filtering per bloccare domini C2 noti',
    'Utilizzare application whitelisting per prevenire esecuzione malware',
    'Implementare network segmentation per limitare lateral movement',
  ],
}
```

#### Data Exfiltration

```typescript
data_exfiltration: {
  threatType: 'data_exfiltration',
  summary: 'Esfiltrazione dati rilevata: trasferimento anomalo di grandi quantità di dati.',
  riskLevel: 'high',
  immediateActions: [
    {
      priority: 'immediate',
      category: 'network',
      action: 'Blocca Connessione',
      description: 'Interrompere immediatamente la connessione in corso',
      technicalDetails: 'iptables -A OUTPUT -s <SOURCE_IP> -d <DEST_IP> -j DROP',
    },
    {
      priority: 'immediate',
      category: 'endpoint',
      action: 'Isola Endpoint Sorgente',
      description: 'Isolare l\'endpoint da cui origina il trasferimento dati',
    },
    // ... altre azioni
  ],
  preventionMeasures: [
    'Implementare DLP (Data Loss Prevention) solution',
    'Configurare egress filtering per bloccare trasferimenti anomali',
    'Implementare file integrity monitoring su dati sensibili',
    'Utilizzare encryption per dati at-rest e in-transit',
  ],
}
```

### 8.5 Metodi Pubblici

```typescript
class RemediationManager {
  // Ottiene remediation completa per tipo minaccia
  getRemediation(threatType: ThreatType): ThreatRemediation
  
  // Ottiene tutte le remediation (esclude 'normal')
  getAllRemediations(): ThreatRemediation[]
  
  // Filtra azioni per priorità
  getActionsByPriority(
    threatType: ThreatType,
    priority: 'immediate' | 'high' | 'medium' | 'low'
  ): RemediationAction[]
  
  // Filtra azioni per categoria
  getActionsByCategory(
    threatType: ThreatType,
    category: 'network' | 'endpoint' | 'monitoring' | 'investigation'
  ): RemediationAction[]
}
```

### 8.6 Esempio Utilizzo

```typescript
import { RemediationManager } from '@/lib/remediation-actions';

const remediationManager = new RemediationManager();

// Ottieni remediation per DDoS
const ddosRemediation = remediationManager.getRemediation('ddos');

console.log(ddosRemediation.summary);
// "Attacco DDoS rilevato: traffico anomalo..."

// Filtra solo azioni immediate
const immediateActions = remediationManager.getActionsByPriority('ddos', 'immediate');
immediateActions.forEach(action => {
  console.log(`[${action.category}] ${action.action}`);
  if (action.technicalDetails) {
    console.log(`Command: ${action.technicalDetails}`);
  }
});

// Output:
// [network] Attiva Rate Limiting
// Command: iptables -A INPUT -p tcp --dport 80 -m limit...
// [network] Blocca IP Sorgenti Malevoli
// Command: iptables -A INPUT -s <MALICIOUS_IP> -j DROP
```

---

## 9. System Orchestrator

### 9.1 Responsabilità

Il `NetFlowSystem` coordina tutti gli agenti e gestisce il lifecycle del sistema.

### 9.2 Ciclo di Elaborazione

```typescript
private processNetFlowCycle(): void {
  // 1. Determina se generare attacco (15% probabilità)
  const random = Math.random();
  let attackType: AttackType | null = null;
  
  if (random < 0.03) attackType = 'ddos';
  else if (random < 0.06) attackType = 'portscan';
  else if (random < 0.08) attackType = 'c2';
  
  // 2. Genera packet NetFlow
  const packet = this.simulator.generatePacket(attackType);
  
  // 3. Raccolta e feature engineering
  const features = this.collector.collectPacket(packet);
  
  // 4. Analisi anomalie
  const detections = this.detector.analyzeFlows(features);
  
  // 5. Logging minacce
  for (const detection of detections) {
    this.logger.logThreat(detection);
  }
  
  // 6. Update timestamp
  this.lastProcessTime = Date.now();
}
```

### 9.3 API Pubblica

```typescript
class NetFlowSystem {
  // Avvia sistema con intervallo specificato
  start(intervalMs: number = 2000): void
  
  // Ferma sistema
  stop(): void
  
  // Reset stato completo
  reset(): void
  
  // Ottiene stato sistema
  getStatus(): SystemStatus
  
  // Ottiene riferimenti agli agenti
  getSimulator(): NetFlowSimulator
  getCollector(): NetFlowCollector
  getDetector(): MLAnomalyDetector
  getLogger(): ThreatLogger
}

interface SystemStatus {
  isRunning: boolean;
  uptime: number;
  cyclesProcessed: number;
  lastProcessTime: number;
}
```

---

## 10. Shared System Manager ⭐ NUOVO

### 10.1 Responsabilità

Gestire istanza singleton del NetFlowSystem e RemediationManager per garantire:
- Persistenza stato tra navigazioni tab
- Nessuna ricreazione non intenzionale del sistema
- Accesso condiviso da tutti i componenti

### 10.2 File

**Percorso**: `src/lib/shared-netflow-system.ts`

### 10.3 Implementazione Singleton Pattern

```typescript
class SharedNetFlowSystemManager {
  // Istanza singleton statica
  private static instance: SharedNetFlowSystemManager;
  
  // Componenti gestiti
  private system: NetFlowSystem;
  private remediationManager: RemediationManager;

  // Costruttore privato (previene new esterno)
  private constructor() {
    console.log('[SharedSystemManager] Creating singleton instance');
    this.system = new NetFlowSystem();
    this.remediationManager = new RemediationManager();
  }

  // Metodo pubblico per ottenere istanza
  public static getInstance(): SharedNetFlowSystemManager {
    if (!SharedNetFlowSystemManager.instance) {
      SharedNetFlowSystemManager.instance = new SharedNetFlowSystemManager();
    }
    return SharedNetFlowSystemManager.instance;
  }

  // Getter per sistema
  public getSystem(): NetFlowSystem {
    return this.system;
  }

  // Getter per remediation manager
  public getRemediationManager(): RemediationManager {
    return this.remediationManager;
  }
}

// Export istanza singleton
export const sharedSystemManager = SharedNetFlowSystemManager.getInstance();
```

### 10.4 Vantaggi Architetturali

#### Problema Risolto

**Versione 1.0** (prima del singleton):
```typescript
// In ogni componente
const [system] = useState(() => new NetFlowSystem());

// Problema:
// - Navigare tra tab ricrea componente
// - useState crea NUOVA istanza
// - Sistema vecchio fermato
// - Minacce perse
```

**Versione 2.0** (con singleton):
```typescript
// In ogni componente
const systemRef = useRef(sharedSystemManager.getSystem());

// Vantaggi:
// ✅ Stesso sistema condiviso
// ✅ Navigazione tra tab preserva stato
// ✅ Minacce persistenti mantenute
// ✅ Nessuna ricreazione non intenzionale
```

#### Garantisce

1. **Persistenza Stato**: Sistema rimane attivo cambiando tab
2. **Minacce Persistenti**: Retention funziona correttamente
3. **Performance**: Nessun overhead ricreazione
4. **Consistency**: Dati consistenti tra viste diverse
5. **Memory**: Una sola istanza in memoria

### 10.5 Utilizzo nei Componenti

```typescript
// In NetFlowDashboard.tsx
import { sharedSystemManager } from '@/lib/shared-netflow-system';

export default function NetFlowDashboard() {
  // useRef invece di useState per non ricreare
  const systemRef = useRef(sharedSystemManager.getSystem());
  const remediationManagerRef = useRef(sharedSystemManager.getRemediationManager());

  // Sistema persiste tra render!
  const handleStart = () => {
    systemRef.current.start(2000);
  };
  
  // Remediation sempre accessibile
  const getRemediation = (threatType: ThreatType) => {
    return remediationManagerRef.current.getRemediation(threatType);
  };
}
```

### 10.6 Lifecycle

```
Application Startup
    ↓
SharedNetFlowSystemManager.getInstance() chiamato
    ↓
Se instance === null:
  → Crea nuova istanza
  → Crea NetFlowSystem
  → Crea RemediationManager
    ↓
Ritorna instance
    ↓
Componenti accedono via getSystem() / getRemediationManager()
    ↓
Singleton persiste per tutta la sessione browser
```

---

## 11. Frontend Dashboard

### 11.1 Architettura Componenti

```
NetFlowDashboard (Container Component)
├── Header
│   ├── Title + Icon
│   └── Control Buttons (Start/Stop/Reset)
├── SystemStatus Card
│   └── AgentStatus × 4
├── Stats Cards Grid
│   ├── Total Flows
│   ├── Total Packets
│   ├── Total Bytes
│   └── Threats Detected
└── Tabs
    ├── ThreatsTab
    │   └── ThreatCard × N (scrollable)
    ├── MSSPTab ⭐ NUOVO (Integrated)
    │   ├── MSSPOverviewStats
    │   │   ├── PMI Monitorate
    │   │   ├── Minacce Attive (10min retention)
    │   │   ├── PMI Critiche
    │   │   └── PMI in Attenzione
    │   ├── Grid Layout (cols-3)
    │   │   ├── PMIClientsList (col-1)
    │   │   └── ThreatDetails (col-2)
    │   │       ├── PMIDetailsCard
    │   │       ├── PMIThreatsListCard
    │   │       └── RemediationPanel ⭐
    │   │           ├── Risk Level Summary
    │   │           ├── Immediate Actions
    │   │           │   └── ActionCard × N
    │   │           ├── Follow-up Actions
    │   │           │   └── ActionCard × N
    │   │           └── Prevention Measures
    ├── StatisticsTab
    │   ├── Collector Stats
    │   └── Threat Type Distribution
    ├── ArchitectureTab
    │   └── Architecture Diagram
    └── ExportTab
        ├── Export Logs (TXT)
        └── Export Dataset (CSV)
```

### 11.2 State Management

```typescript
// Sistema condiviso via Singleton
const systemRef = useRef(sharedSystemManager.getSystem());
const remediationManagerRef = useRef(sharedSystemManager.getRemediationManager());

// State dashboard locale
const [isRunning, setIsRunning] = useState(false);
const [stats, setStats] = useState({
  collector: { totalFlows: 0, ... },
  detector: { totalAnalyzed: 0, ... },
  logs: [] as ThreatLog[],
});
const [uptime, setUptime] = useState(0);

// MSSP state ⭐ NUOVO
const [selectedPMI, setSelectedPMI] = useState<string | null>(null);
const [selectedThreat, setSelectedThreat] = useState<ThreatLog | null>(null);
const [pmiClients, setPmiClients] = useState<PMIClient[]>(mockPMIs);
const [persistentThreats, setPersistentThreats] = useState<Map<string, PersistentThreat>>(new Map());
const threatsMapRef = useRef<Map<string, PersistentThreat>>(new Map());
```

### 11.3 Minacce Persistenti ⭐ NUOVO

#### Struttura Dati

```typescript
interface PersistentThreat extends ThreatLog {
  firstSeenAt: number;    // Timestamp prima rilevazione
  lastSeenAt: number;     // Timestamp ultimo aggiornamento
}

const THREAT_RETENTION_TIME = 10 * 60 * 1000; // 10 minuti
```

#### Algoritmo Retention

```typescript
const updateStats = useCallback(() => {
  // ... ottieni recent logs dal sistema ...
  
  const criticalThreats = recentLogs.filter(
    log => log.severity === 'critical' || log.severity === 'high' || log.severity === 'medium'
  );

  const now = Date.now();
  const currentThreatsMap = new Map(threatsMapRef.current);

  // 1. AGGIUNGI/AGGIORNA minacce
  criticalThreats.forEach(threat => {
    const key = `${threat.sourceIP}-${threat.destinationIP}-${threat.threatType}`;
    
    if (currentThreatsMap.has(key)) {
      // Minaccia già esistente → aggiorna lastSeenAt
      const existing = currentThreatsMap.get(key)!;
      currentThreatsMap.set(key, {
        ...threat,
        firstSeenAt: existing.firstSeenAt,  // Mantieni first seen
        lastSeenAt: now,                    // Aggiorna last seen
      });
    } else {
      // Nuova minaccia → aggiungi con timestamp correnti
      currentThreatsMap.set(key, {
        ...threat,
        firstSeenAt: now,
        lastSeenAt: now,
      });
    }
  });

  // 2. CLEANUP minacce obsolete
  for (const [key, threat] of currentThreatsMap.entries()) {
    const timeSinceLastSeen = now - threat.lastSeenAt;
    if (timeSinceLastSeen > THREAT_RETENTION_TIME) {
      console.log(`[Cleanup] Removing expired threat: ${key}`);
      currentThreatsMap.delete(key);
    }
  }

  // 3. SALVA stato aggiornato
  threatsMapRef.current = currentThreatsMap;
  setPersistentThreats(new Map(currentThreatsMap));
}, []);
```

#### Vantaggi

- ✅ **Minacce visibili anche dopo stop sistema** (per 10 minuti)
- ✅ **Analisi post-incidente** facilitata
- ✅ **MSSP può arrivare in ritardo** e vedere minacce recenti
- ✅ **Cleanup automatico** dopo retention period
- ✅ **Memory efficient**: solo minacce attive in memoria

### 11.4 Vista MSSP ⭐ NUOVO

#### Componente MSSPView

**Responsabilità**: Dashboard multi-cliente per Managed Security Service Providers

```typescript
function MSSPView({
  isSystemRunning,
  pmiClients,
  persistentThreats,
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
}: MSSPViewProps)
```

#### Layout

**Grid Responsive**:
- Desktop (lg+): 3 colonne (1 PMI list + 2 details/remediation)
- Mobile: 1 colonna (stack verticale)

**Overview Stats**: 4 card metriche aggregate
- PMI Monitorate (totale clienti)
- Minacce Attive (ultimi 10 min)
- PMI in Stato Critico (≥3 minacce)
- PMI in Attenzione (1-2 minacce)

#### PMI Clients Management

```typescript
interface PMIClient {
  id: string;                    // "pmi_001"
  name: string;                  // "Acme Manufacturing SRL"
  industry: string;              // "Manifatturiero"
  status: 'healthy' | 'warning' | 'critical';
  activeThreats: number;         // Contatore minacce attive
  lastUpdate: number;            // Timestamp ultimo update
}

// Mock data (4 PMI clienti)
const mockPMIs: PMIClient[] = [
  { id: 'pmi_001', name: 'Acme Manufacturing SRL', industry: 'Manifatturiero', status: 'healthy', ... },
  { id: 'pmi_002', name: 'TechSoft Solutions', industry: 'IT Services', status: 'warning', ... },
  { id: 'pmi_003', name: 'Retail Express SPA', industry: 'Retail', status: 'healthy', ... },
  { id: 'pmi_004', name: 'Studio Legale Rossi', industry: 'Servizi Professionali', status: 'critical', ... },
];
```

#### Distribuzione Minacce tra PMI

```typescript
// Algoritmo: modulo index per distribuzione uniforme
const getPMIThreats = (pmiId: string): PersistentThreat[] => {
  const index = pmiClients.findIndex(p => p.id === pmiId);
  const allThreatsArray = Array.from(persistentThreats.values());
  return allThreatsArray.filter((_, i) => i % 4 === index);
};

// Esempio:
// allThreats = [T1, T2, T3, T4, T5, T6, T7, T8]
// PMI 0 (index 0): T1, T5 (i % 4 === 0)
// PMI 1 (index 1): T2, T6 (i % 4 === 1)
// PMI 2 (index 2): T3, T7 (i % 4 === 2)
// PMI 3 (index 3): T4, T8 (i % 4 === 3)
```

#### Stati PMI Automatici

```typescript
const updatedPMIs = mockPMIs.map((pmi, index) => {
  const pmiThreats = activeThreatsArray.filter((_, i) => i % 4 === index);
  
  return {
    ...pmi,
    activeThreats: pmiThreats.length,
    status: pmiThreats.length >= 3 ? 'critical' : 
            pmiThreats.length > 0 ? 'warning' : 'healthy',
    lastUpdate: Date.now(),
  };
});
```

**Logica Stati**:
- `activeThreats >= 3` → **Critical** 🔴
- `activeThreats >= 1` → **Warning** 🟡
- `activeThreats === 0` → **Healthy** 🟢

### 11.5 Remediation Panel Component ⭐ NUOVO

```typescript
function RemediationPanel({ 
  threat, 
  remediation 
}: { 
  threat: ThreatLog; 
  remediation: ThreatRemediation;
}) {
  return (
    <Card className="p-8 border-4 border-red-600 bg-gradient-to-br from-red-50 to-orange-50 dark:from-red-950 dark:to-orange-950 shadow-2xl">
      {/* Header con icona target animata */}
      <div className="flex items-center gap-3 mb-6 pb-4 border-b-2">
        <div className="p-3 rounded-lg bg-red-600 text-white animate-pulse">
          <Target className="w-8 h-8" />
        </div>
        <div>
          <h3 className="text-2xl font-black text-red-700">
            AZIONI DI REMEDIATION CONSIGLIATE
          </h3>
          <p className="text-sm text-red-600 font-medium mt-1">
            Minaccia: {threat.threatType.replace('_', ' ').toUpperCase()}
          </p>
        </div>
      </div>
      
      {/* Risk Level Summary */}
      <div className={`p-5 rounded-xl border-3 ${
        remediation.riskLevel === 'critical' ? 'bg-red-100 dark:bg-red-900' :
        remediation.riskLevel === 'high' ? 'bg-orange-100 dark:bg-orange-900' :
        'bg-yellow-100 dark:bg-yellow-900'
      }`}>
        <h4 className="font-black text-xl mb-2">
          ⚠️ LIVELLO DI RISCHIO: {remediation.riskLevel.toUpperCase()}
        </h4>
        <p className="font-semibold">{remediation.summary}</p>
      </div>
      
      {/* Immediate Actions */}
      {remediation.immediateActions.length > 0 && (
        <div className="mt-6">
          <h4 className="text-xl font-black mb-4 text-red-700">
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
        <div className="mt-6">
          <h4 className="text-xl font-black mb-4 text-orange-700">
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
        <div className="mt-6">
          <h4 className="text-xl font-black mb-4 text-blue-700">
            🛡️ MISURE PREVENTIVE PER IL FUTURO
          </h4>
          <ul className="space-y-3">
            {remediation.preventionMeasures.map((measure, index) => (
              <li key={index} className="flex items-start gap-3 p-4 bg-white dark:bg-slate-800 rounded-lg shadow border-2">
                <CheckCircle className="w-6 h-6 text-green-600 mt-0.5" />
                <span>{measure}</span>
              </li>
            ))}
          </ul>
        </div>
      )}
    </Card>
  );
}
```

#### ActionCard Component

```typescript
function ActionCard({ action }: { action: RemediationAction }) {
  const priorityColors = {
    immediate: 'border-red-700 bg-red-100 dark:bg-red-900',
    high: 'border-orange-700 bg-orange-100 dark:bg-orange-900',
    medium: 'border-yellow-700 bg-yellow-100 dark:bg-yellow-900',
    low: 'border-blue-700 bg-blue-100 dark:bg-blue-900',
  };

  const categoryIcons = {
    network: <Network className="w-6 h-6" />,
    endpoint: <Target className="w-6 h-6" />,
    monitoring: <Shield className="w-6 h-6" />,
    investigation: <AlertCircle className="w-6 h-6" />,
  };

  return (
    <div className={`p-6 rounded-xl border-3 shadow-xl ${priorityColors[action.priority]}`}>
      {/* Header con icona categoria */}
      <div className="flex items-start justify-between mb-4">
        <div className="flex items-center gap-3">
          <div className="p-2 bg-slate-800 dark:bg-slate-200 text-white dark:text-slate-900 rounded-lg">
            {categoryIcons[action.category]}
          </div>
          <h5 className="text-lg font-black">{action.action}</h5>
        </div>
        <Badge variant="outline" className="capitalize">
          {action.category}
        </Badge>
      </div>
      
      {/* Descrizione */}
      <p className="text-base font-medium mb-4 leading-relaxed">
        {action.description}
      </p>
      
      {/* Technical Details (se presenti) */}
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
```

**Features**:
- Colori codificati per priorità
- Icone specifiche per categoria
- Badge categoria
- Comando tecnico con syntax highlighting (green-on-black terminal style)
- Responsive layout

### 11.6 Polling Real-time

```typescript
useEffect(() => {
  console.log('[Dashboard] Component mounted - checking system status');
  
  const initialStatus = systemRef.current.getStatus();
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
    // ⚠️ NON fermare sistema (persiste con singleton)
  };
}, [updateStats]);
```

**Importante**:
- Interval si ferma quando componente unmount
- Sistema NON si ferma (singleton persiste)
- Re-mount del componente riprende polling
- Stato sistema preservato

---

## 12. Flusso Dati End-to-End

### Esempio Completo: Rilevamento DDoS con Remediation

#### Step 1: Simulator Genera Attacco

```json
{
  "header": {
    "version": 5,
    "count": 85,
    "flowSequence": 42
  },
  "records": [
    {
      "srcAddr": "203.0.113.50",
      "dstAddr": "192.168.1.100",
      "srcPort": 45123,
      "dstPort": 80,
      "protocol": 6,
      "packets": 1,
      "bytes": 60,
      "tcpFlags": 2,  // SYN
      "duration": 100
    },
    // ... 84 record simili con IP sorgenti diversi
  ]
}
```

#### Step 2: Collector Estrae Features

```json
[
  {
    "flowId": "flow_1234",
    "srcAddr": "203.0.113.50",
    "dstAddr": "192.168.1.100",
    "bytesPerPacket": 60,
    "packetsPerSecond": 10,
    "dstAddrFrequency": 85,  // Stesso IP in 85 flussi!
    "srcPortEntropy": 6.4,   // Alta entropia (IP diversi)
    "tcpFlags": 2
  },
  // ... 84 features simili
]
```

#### Step 3: Detector Rileva Anomalia

```json
{
  "flowId": "flow_1234",
  "threatType": "ddos",
  "confidence": 0.925,
  "description": "DDoS attack: 85 flows targeting 192.168.1.100, SYN ratio 100%",
  "srcAddr": "multiple",
  "dstAddr": "192.168.1.100",
  "dstPort": 80,
  "features": {
    "packets": 85,
    "bytes": 5100,
    "bytesPerSecond": 17000
  }
}
```

#### Step 4: Logger Crea Log

```json
{
  "logId": "LOG_000042",
  "timestamp": 1699876992000,
  "threatType": "ddos",
  "severity": "critical",
  "confidence": 0.925,
  "description": "DDoS attack: 85 flows targeting 192.168.1.100...",
  "actionTaken": "Block source IPs immediately, Enable rate limiting"
}
```

#### Step 5: Persistent Threats Storage ⭐ NUOVO

```typescript
// In updateStats()
const key = "multiple-192.168.1.100-ddos";

threatsMapRef.current.set(key, {
  ...threat,
  firstSeenAt: Date.now(),
  lastSeenAt: Date.now(),
});

// Minaccia persiste per 10 minuti
// Aggiornata ogni volta che viene ri-rilevata
```

#### Step 6: PMI Status Update ⭐ NUOVO

```typescript
// Distribuzione minaccia alla PMI appropriata
const pmiIndex = threatIndex % 4;  // Esempio: threat #42 % 4 = 2

// PMI 2 (Retail Express SPA) riceve questa minaccia
updatedPMIs[2].activeThreats += 1;
updatedPMIs[2].status = 'warning';  // 1 minaccia → warning
```

#### Step 7: Dashboard Visualizza nella Vista MSSP

**Lista PMI**:
```
┌───────────────────────────────┐
│ Retail Express SPA     🟡    │
│ Retail                        │
│ ● Attenzione    1 minaccia    │
└───────────────────────────────┘
```

**Dettaglio PMI** (quando selezionata):
```
┌─────────────────────────────────────────────────────┐
│ [CRITICAL] DDoS Attack                              │
│ Confidence: 92.5%                                   │
│ Source: multiple:0 → Dest: 192.168.1.100:80        │
│ 85 packets | 5.1 KB | 5.2s duration                │
│ 👆 Clicca per vedere AZIONI DI REMEDIATION         │
└─────────────────────────────────────────────────────┘
```

#### Step 8: Utente Click su Minaccia → Panel Remediation ⭐ NUOVO

```typescript
const handleThreatClick = (threat: ThreatLog) => {
  setSelectedThreat(threat);
  const remediation = remediationManagerRef.current.getRemediation(threat.threatType);
  // Render RemediationPanel component
};
```

**Panel Visualizzato**:
```
┌────────────────────────────────────────────────────┐
│ 🎯 AZIONI DI REMEDIATION CONSIGLIATE              │
│ Minaccia: DDOS ATTACK                             │
├────────────────────────────────────────────────────┤
│ ⚠️ LIVELLO DI RISCHIO: CRITICAL                   │
│ DDoS attack detected: High risk...                │
│                                                    │
│ 🔴 AZIONI IMMEDIATE                               │
│ ┌────────────────────────────────────────────┐   │
│ │ 🌐 Attiva Rate Limiting                    │   │
│ │ Implementare rate limiting sul firewall... │   │
│ │ 💻 COMANDO TECNICO:                        │   │
│ │ iptables -A INPUT -p tcp --dport 80 -m ... │   │
│ └────────────────────────────────────────────┘   │
│                                                    │
│ ┌────────────────────────────────────────────┐   │
│ │ 🚫 Blocca IP Sorgenti Malevoli            │   │
│ │ Aggiungere regole di blocco per gli IP... │   │
│ │ 💻 COMANDO TECNICO:                        │   │
│ │ iptables -A INPUT -s <MALICIOUS_IP> ...   │   │
│ └────────────────────────────────────────────┘   │
│                                                    │
│ 📋 AZIONI DI FOLLOW-UP                            │
│ - Analisi Forensics                               │
│ - Revisione ACL                                   │
│                                                    │
│ 🛡️ MISURE PREVENTIVE                             │
│ ✓ Implementare firewall con anti-DDoS            │
│ ✓ CDN e load balancer                            │
└────────────────────────────────────────────────────┘
```

#### Step 9: Operatore MSSP Esegue Azioni

1. **Copia comando** rate limiting da panel
2. **Esegue su firewall** cliente
3. **Copia comando** blocco IP
4. **Esegue su firewall** cliente
5. **Monitor dashboard**: attack volume decreasing
6. **Export log** per documentation
7. **Schedule follow-up** azioni per giorno successivo

---

## 13. Algoritmi di Machine Learning

### 13.1 Panoramica

Il sistema implementa **3 algoritmi ML complementari**:

| Algoritmo | Tipo | Forza | Debolezza |
|-----------|------|-------|-----------|
| **Isolation Forest** | Unsupervised | Rileva outlier multi-dimensionali | Richiede tuning threshold |
| **K-Means** | Clustering | Identifica gruppi traffico simile | Richiede specificare K |
| **DBSCAN** | Density-based | Trova cluster di forme arbitrarie | Sensibile a epsilon |

### 13.2 Isolation Forest - Dettaglio Implementazione

#### Teoria

**Paper**: Liu, Fei Tony, Kai Ming Ting, and Zhi-Hua Zhou. "Isolation forest." 2008 eighth ieee international conference on data mining. IEEE, 2008.

**Intuizione**: Le anomalie sono "facili da isolare" perché hanno caratteristiche rare che le distinguono rapidamente dalla massa.

**Analogia**: In una foresta di persone, per isolare "un gigante" bastano poche domande ("Sei più alto di 2m?"). Per isolare una persona media servono molte più domande.

#### Algoritmo

**Training**:
```
For i = 1 to numTrees (default 100):
  1. Sample casuale di sampleSize (default 256) punti
  2. Costruisci albero ricorsivamente:
     a. Se depth >= maxDepth OR data.length <= 1:
        → Nodo foglia
     b. Altrimenti:
        - Scegli feature casuale
        - Scegli split casuale tra min e max
        - Partiziona: left (< split), right (≥ split)
        - Ricorsione su left e right
```

**Prediction**:
```
For each punto:
  1. Calcola path length in ogni albero
  2. Path length = numero split fino a foglia
  3. avgPathLength = media su tutti gli alberi
  4. c = expectedPathLength(sampleSize)  // Normalizzazione
  5. anomalyScore = 2^(-avgPathLength / c)
```

**Expected Path Length** (per albero binario):
```
c(n) = 2H(n-1) - 2(n-1)/n
dove H(n) = ln(n) + γ  (γ = Eulero-Mascheroni = 0.5772)
```

#### Esempio Pratico

**Training su traffico normale**:
```
100 flussi normali:
- 80% HTTP/HTTPS (porta 80/443, ~5-8KB)
- 15% DNS (porta 53, ~200B)
- 5% SSH (porta 22, ~1.5KB)
```

**Costruzione albero (esempio)**:
```
Root: Split su bytesPerSecond = 5000
  ├─ Left (< 5000): 90 flussi → Split su dstPort = 100
  │   ├─ Left (< 100): 15 flussi (DNS)
  │   └─ Right (≥ 100): 75 flussi (HTTP/HTTPS/SSH)
  └─ Right (≥ 5000): 10 flussi (edge cases)
```

**Prediction su anomalia**:
```
Flow anomalo: DDoS con 50000 bytesPerSecond
Path:
  Root → Right (≥ 5000) → ... → Foglia
Path length: 3 (molto corto!)

avgPathLength su 100 alberi: 3.2
c(256) ≈ 10.5
anomalyScore = 2^(-3.2/10.5) = 0.81 > 0.6 → ANOMALY!
```

**Prediction su normale**:
```
Flow normale: HTTPS con 2000 bytesPerSecond
Path:
  Root → Left → Right → ... → Foglia (molti split)
Path length: 8 (lungo)

avgPathLength: 8.1
anomalyScore = 2^(-8.1/10.5) = 0.53 < 0.6 → NORMAL
```

### 13.3 K-Means - Dettaglio Implementazione

#### Teoria

**Algoritmo Lloyd** (1957)

**Obiettivo**: Partizionare n punti in K cluster minimizzando within-cluster variance:
```
argmin Σ Σ ||x - μk||²
        k x∈Ck
```

#### Algoritmo

**Training**:
```
1. Inizializzazione (k-means++):
   - Scegli primo centroide casuale
   - Per ogni nuovo centroide:
     * Calcola D(x) = distanza da centroide più vicino
     * Scegli nuovo centroide con probabilità ∝ D(x)²
     
2. Iterazione Lloyd:
   Repeat until convergence (max 100 iterations):
     a. Assignment: assegna ogni punto al centroide più vicino
     b. Update: ricalcola centroidi come media dei punti assegnati
     
3. Convergenza quando centroidi non cambiano
```

**Prediction**:
```
For each punto:
  1. Calcola distanza euclidea da ogni centroide
  2. minDistance = min(distances)
  3. If minDistance > threshold (2.5): ANOMALY
```

#### Esempio Pratico

**Training identifica 5 cluster**:
```
Cluster 0: HTTP (80% punti)
  - Centro: [50, 5000, 1.2, 100, 42, 4200, *, 80, 6, ...]
  - Caratteristiche: porta 80, ~5KB, PPS medio

Cluster 1: HTTPS (15% punti)
  - Centro: [60, 8000, 1.5, 133, 40, 5300, *, 443, 6, ...]
  
Cluster 2: DNS (3% punti)
  - Centro: [2, 200, 0.05, 100, 40, 4000, *, 53, 17, ...]
  
Cluster 3: SSH (1.5% punti)
  - Centro: [20, 1500, 0.8, 75, 25, 1875, *, 22, 6, ...]
  
Cluster 4: SMTP (0.5% punti)
  - Centro: [15, 3000, 1.0, 200, 15, 3000, *, 25, 6, ...]
```

**Prediction su anomalia**:
```
Flow anomalo: C2 su porta 8443, 500 byte, beaconing regolare
Features: [10, 500, 0.3, 50, 33, 1667, *, 8443, 6, ...]

Distanze da cluster:
- Cluster 0 (HTTP): 4.8
- Cluster 1 (HTTPS): 4.2
- Cluster 2 (DNS): 3.9
- Cluster 3 (SSH): 3.6
- Cluster 4 (SMTP): 4.1

minDistance = 3.6 > 2.5 → ANOMALY!
```

### 13.4 DBSCAN - Dettaglio Implementazione

#### Teoria

**Paper**: Ester, Martin, et al. "A density-based algorithm for discovering clusters in large spatial databases with noise." Kdd. Vol. 96. No. 34. 1996.

**Intuizione**: I cluster sono regioni dense separate da regioni sparse. Punti in regioni sparse = noise (anomalie).

**Definizioni**:
- **Core point**: Ha ≥ minPoints vicini entro raggio ε
- **Border point**: Ha < minPoints vicini ma è nel raggio ε di un core point
- **Noise point**: Né core né border (ANOMALIA)

#### Algoritmo

**Training**:
```
1. For each punto p non ancora visitato:
   a. Trova vicini entro ε: N(p) = {q | dist(p,q) ≤ ε}
   b. If |N(p)| < minPoints:
      → Marca p come NOISE (candidato anomalia)
   c. Else:
      → p è core point, crea nuovo cluster C
      → Espandi cluster: aggiungi tutti i vicini e i loro vicini (ricorsivo)
      
2. Output:
   - Clusters: array di cluster (punti appartenenti)
   - Noise: array di punti noise
```

**Prediction**:
```
For each nuovo punto p:
  1. If p era nel training e marcato noise: ANOMALY
  2. Else: calcola |N(p)| (implementazione semplificata)
  3. If |N(p)| < minPoints: ANOMALY
```

#### Esempio Pratico

**Training su 500 flussi**:
```
Parametri: ε = 0.5, minPoints = 5

Cluster 0: 380 punti (HTTP/HTTPS normale)
  - Regione densa centrata su traffico web

Cluster 1: 60 punti (DNS normale)
  - Regione densa per query DNS

Cluster 2: 20 punti (SSH normale)
  - Regione densa per sessioni SSH

Noise: 40 punti (8% del totale)
  - Punti isolati: traffico edge case, alcuni falsi positivi
```

**Prediction su anomalia**:
```
Flow anomalo: Port scan 30 porte diverse
Features normalizzate: [...]

Vicini entro ε=0.5: 1 punto (molto isolato!)
1 < minPoints (5) → NOISE → ANOMALY!
```

### 13.5 Ensemble Voting - Strategia

**Rationale**: Nessun algoritmo è perfetto. Combinare algoritmi complementari riduce falsi positivi e aumenta robustezza.

**Voting Schema**:
```
Isolation Forest → binary vote (score > 0.6)
K-Means         → binary vote (distance > 2.5)
DBSCAN          → binary vote (is noise)

Total votes: 0, 1, 2, or 3

If votes ≥ 2:
  isAnomaly = TRUE
  confidence = votes / 3
```

**Casi**:

**Consensus forte (3/3 votes)**:
```
IF: 0.85 → ✓
KM: 4.5  → ✓
DB: noise → ✓

→ Confidence 1.0, sicuramente anomalia
```

**Majority (2/3 votes)**:
```
IF: 0.72 → ✓
KM: 3.1  → ✓
DB: not noise → ✗

→ Confidence 0.67, probabile anomalia
```

**Minority (1/3 votes)**:
```
IF: 0.55 → ✗
KM: 1.8  → ✗
DB: noise → ✓

→ Confidence 0.33, probabilmente normale (no detection)
```

### 13.6 Tuning Parametri ML

**Isolation Forest**:
- `numTrees`: Default 100. ↑ = più accurato ma più lento
- `sampleSize`: Default 256. Deve essere < training set size
- `threshold`: Default 0.6. ↑ = meno detection, ↓ = più detection

**K-Means**:
- `k`: Default 5. Scegli basandoti su varietà traffico normale
- `threshold`: Default 2.5 std dev. ↑ = meno detection

**DBSCAN**:
- `epsilon`: Default 0.5. ↑ = cluster più larghi (meno noise)
- `minPoints`: Default 5. ↑ = richiede densità maggiore

**Ensemble**:
- Voting threshold: Default ≥2/3. Può essere 3/3 per zero false positive

---

## 14. Performance e Scalabilità

### 14.1 Metriche Attuali (POC)

| Metrica | Valore | Note |
|---------|--------|------|
| **Throughput** | 50-100 flows/s | Limitato da UI rendering |
| **Latency** | < 2s | Generazione → Log |
| **Memory** | ~55 MB | Per 10,000 flussi + ML models |
| **CPU** | < 5% | Su MacBook Pro M1 |
| **Storage Log** | ~1 KB/threat | Formato TXT |
| **Remediation Lookup** | ~1 ms | O(1) hashmap |
| **Persistent Threats** | ~100 KB | 1000 minacce con 10min retention |

### 14.2 Complessità Algoritmica

| Operazione | Complessità | Note |
|------------|-------------|------|
| Collector parsing | O(n) | n = numero record |
| DDoS detection | O(n * m) | m = IP destinazione unici |
| Port scan detection | O(n * k) | k = IP sorgente unici |
| C2 detection | O(n * p) | p = coppie connection |
| Exfiltration detection | O(n) | Analisi per-flow |
| Export CSV | O(n) | Serializzazione lineare |
| **Remediation lookup** | **O(1)** | Hashmap per threat type |
| **Persistent threats insert** | **O(1)** | Map.set() |
| **Persistent threats cleanup** | **O(n)** | Iterate all threats ogni secondo |

### 14.3 Bottleneck Identificati

1. **UI Rendering** (50% tempo)
   - Soluzione: Virtual scrolling per liste lunghe
   - React.memo per componenti pesanti

2. **String concatenation** (CSV export)
   - Soluzione: Stream-based writing
   - Chunked processing

3. **Map lookup** (frequency counting)
   - Già ottimizzato: O(1) access
   - Considerare Bloom filter per scale massive

4. **Persistent threats cleanup** (trascurabile)
   - O(n) ogni secondo ma n tipicamente < 100
   - Overhead: ~10ms

### 14.4 Memory Usage

```
Component                        Size        Notes
─────────────────────────────────────────────────────
Base system                      ~30 MB      Initial
Flow buffer (10k flows)          ~5 MB       Circular buffer
ML models                        ~5 MB       100 trees + clusters
Threat logs (1k entries)         ~1 MB       Recent logs
Persistent threats map           ~100 KB     10min retention
Remediation database            ~50 KB      Loaded once
UI components                    ~10 MB      React virtual DOM
─────────────────────────────────────────────────────
TOTAL (steady state)            ~55 MB      
```

### 14.5 Scalabilità Orizzontale

Per deployment produzione:

```
┌─────────────┐
│   Router    │ NetFlow Export
└──────┬──────┘
       │ UDP 2055
       ▼
┌─────────────────────────────────────┐
│          Load Balancer              │
└──────┬──────────┬──────────┬────────┘
       │          │          │
   ┌───▼───┐  ┌──▼───┐  ┌───▼───┐
   │ Node 1│  │Node 2│  │ Node 3│
   │Collect│  │Detect│  │ Log   │
   └───┬───┘  └──┬───┘  └───┬───┘
       │         │          │
       └─────────┼──────────┘
                 ▼
          ┌──────────┐
          │ Database │
          │(Timeseries)
          └──────────┘
```

**Capacità Stimate**:
- 1,000 flows/s per node
- 100,000 flows/s con 100 nodes
- Latenza < 500ms

---

## 15. Configurazione Avanzata

### 15.1 Threshold Tuning ML

Modificare `src/lib/ml-algorithms.ts`:

```typescript
// Isolation Forest
const isolationForest = new IsolationForest(
  150,    // numTrees (default 100)
  512,    // sampleSize (default 256)
  0.65    // threshold (default 0.6)
);

// K-Means
const kMeans = new KMeansClustering(
  7,      // k clusters (default 5)
  3.0     // threshold distance (default 2.5)
);

// DBSCAN
const dbscan = new DBSCANClustering(
  0.6,    // epsilon (default 0.5)
  7       // minPoints (default 5)
);
```

### 15.2 Training Buffer Size

Modificare `src/lib/ml-anomaly-detector.ts`:

```typescript
private readonly TRAINING_BUFFER_SIZE = 1000;  // Default 500
```

**Raccomandazioni**:
- Min: 300 flussi (sufficiente per pattern base)
- Optimal: 500-1000 flussi (buon bilanciamento)
- Max: 2000+ flussi (molto accurato ma training più lento)

### 15.3 Persistent Threats Retention ⭐ NUOVO

Modificare `src/components/NetFlowDashboard.tsx`:

```typescript
const THREAT_RETENTION_TIME = 10 * 60 * 1000;  // Default: 10 minuti

// Opzioni:
// 5 minuti:  5 * 60 * 1000
// 15 minuti: 15 * 60 * 1000
// 30 minuti: 30 * 60 * 1000
// 1 ora:     60 * 60 * 1000
```

**Considerazioni**:
- ↑ Retention = ↑ Memory usage
- ↑ Retention = migliore analisi post-incidente
- ↓ Retention = cleanup più frequente, minore overhead

### 15.4 Personalizzare Azioni Remediation ⭐ NUOVO

Modificare `src/lib/remediation-actions.ts`:

**Aggiungere Nuova Azione Immediata**:
```typescript
ddos: {
  // ... existing config ...
  immediateActions: [
    // ... existing actions ...
    {
      priority: 'immediate',
      category: 'network',
      action: 'Contatta ISP per Upstream Filtering',
      description: 'Telefonare ISP per attivare mitigation upstream prima del link aziendale',
      technicalDetails: 'Tel: +39-xxx-xxx-xxxx, Riferimento: Ticket #123456',
    },
  ],
}
```

**Aggiungere Nuova Misura Preventiva**:
```typescript
preventionMeasures: [
  // ... existing measures ...
  'Configurare BGP FlowSpec per mitigation automatica',
  'Implementare Anycast per distribuzione geografica',
],
```

### 15.5 Re-training Periodico

```typescript
// Forza re-training ogni 24 ore
setInterval(() => {
  const recentNormalFlows = collector.getRecentFlows(1000)
    .filter(flow => /* criteri per normale */);
  
  detector.retrainML(recentNormalFlows);
}, 24 * 60 * 60 * 1000);
```

### 15.6 Export Modelli ML (Futuro)

Per produzione, salvare modelli trained su disco:

```typescript
// Serialize models
const models = {
  isolationForest: detector.mlEnsemble.isolationForest.serialize(),
  kMeans: detector.mlEnsemble.kMeans.serialize(),
  dbscan: detector.mlEnsemble.dbscan.serialize(),
  normalizationParams: detector.mlEnsemble.normalizationParams
};

fs.writeFileSync('ml-models.json', JSON.stringify(models));

// Load models
const savedModels = JSON.parse(fs.readFileSync('ml-models.json'));
detector.mlEnsemble.load(savedModels);
```

---

## Appendice A: Formato NetFlow v5

### Dimensioni Strutture

```
NetFlow v5 Packet:
  Header:  24 bytes
  Record:  48 bytes × count
  
Total packet size = 24 + (48 × count)
Max count = 30 (Cisco default)
Max packet size ≈ 1464 bytes (fits in MTU)
```

### TCP Flags (bitmask)

```
Bit  Flag  Valore  Significato
0    FIN   1       Finish (chiusura connessione)
1    SYN   2       Synchronize (inizio handshake)
2    RST   4       Reset (abort connessione)
3    PSH   8       Push (invio dati immediato)
4    ACK   16      Acknowledgment
5    URG   32      Urgent pointer

Esempi:
tcpFlags = 2    → Solo SYN (port scan, DDoS)
tcpFlags = 18   → SYN+ACK (handshake response)
tcpFlags = 24   → ACK+PSH (trasferimento dati normale)
```

### Protocol Numbers

```
1   ICMP    Internet Control Message Protocol
6   TCP     Transmission Control Protocol
17  UDP     User Datagram Protocol
47  GRE     Generic Routing Encapsulation
50  ESP     Encapsulating Security Payload
```

---

## Appendice B: Dataset ML Features

### Feature Vector (15 dimensioni)

```
[
  packets,              // Numero pacchetti (≥1)
  bytes,                // Bytes totali (≥40)
  duration,             // Durata flusso (secondi)
  bytesPerPacket,       // bytes / packets
  packetsPerSecond,     // packets / duration
  bytesPerSecond,       // bytes / duration
  srcPort,              // Porta sorgente (0-65535)
  dstPort,              // Porta destinazione (0-65535)
  protocol,             // Protocollo (1, 6, 17, ...)
  tcpFlags,             // TCP flags (bitmask)
  srcAddrFrequency,     // Occorrenze IP source
  dstAddrFrequency,     // Occorrenze IP dest
  srcPortEntropy,       // Entropia Shannon porte src
  dstPortEntropy,       // Entropia Shannon porte dst
  flowDurationMs,       // Durata in millisecondi
]
```

### Normalizzazione per ML

**Z-Score Normalization**:
```python
normalized = (value - mean) / std_dev
```

**Esempio**:
```python
# Feature: packets
mean = 45.2
std_dev = 120.5

value = 200
normalized = (200 - 45.2) / 120.5 = 1.28

value = 10
normalized = (10 - 45.2) / 120.5 = -0.29
```

**Perché Normalizzare**:
- Algoritmi ML sensibili a scale diverse (es: packets vs bytes)
- Z-score porta tutte features a mean=0, std=1
- Migliora convergenza K-Means e accuracy generale

---

## Appendice C: Struttura PMI Clients ⭐ NUOVO

### PMIClient Interface

```typescript
interface PMIClient {
  id: string;                    // Identificativo unico (es: "pmi_001")
  name: string;                  // Nome cliente (es: "Acme Manufacturing SRL")
  industry: string;              // Settore (es: "Manifatturiero")
  status: 'healthy' | 'warning' | 'critical';
  activeThreats: number;         // Contatore minacce attive (ultimi 10min)
  lastUpdate: number;            // Timestamp ultimo aggiornamento
}
```

### Stati PMI

| Stato | Condizione | Colore | Badge |
|-------|-----------|--------|-------|
| **healthy** | activeThreats === 0 | 🟢 Verde | Sicuro |
| **warning** | activeThreats >= 1 && < 3 | 🟡 Giallo | Attenzione |
| **critical** | activeThreats >= 3 | 🔴 Rosso | Critico |

### Mock Data

```typescript
const mockPMIs: PMIClient[] = [
  {
    id: 'pmi_001',
    name: 'Acme Manufacturing SRL',
    industry: 'Manifatturiero',
    status: 'healthy',
    activeThreats: 0,
    lastUpdate: Date.now(),
  },
  {
    id: 'pmi_002',
    name: 'TechSoft Solutions',
    industry: 'IT Services',
    status: 'warning',
    activeThreats: 2,
    lastUpdate: Date.now(),
  },
  {
    id: 'pmi_003',
    name: 'Retail Express SPA',
    industry: 'Retail',
    status: 'healthy',
    activeThreats: 0,
    lastUpdate: Date.now(),
  },
  {
    id: 'pmi_004',
    name: 'Studio Legale Rossi',
    industry: 'Servizi Professionali',
    status: 'critical',
    activeThreats: 5,
    lastUpdate: Date.now(),
  },
];
```

**Nota**: In produzione, sostituire con dati reali da database con autenticazione multi-tenant.

---

## Glossario

| Termine | Definizione |
|---------|-------------|
| **NetFlow** | Protocollo Cisco per export telemetria di rete (flussi) |
| **Flow** | Sequenza unidirezionale di pacchetti con stessi 5-tuple (src/dst IP/port, protocol) |
| **Feature Engineering** | Processo di creazione features significative da dati raw per ML |
| **Entropy (Shannon)** | Misura di casualità/dispersione in una distribuzione |
| **Isolation Forest** | Algoritmo ML unsupervised per anomaly detection basato su alberi |
| **K-Means** | Algoritmo clustering che partiziona dati in K gruppi |
| **DBSCAN** | Density-Based Spatial Clustering of Applications with Noise |
| **Ensemble Learning** | Combinazione di più algoritmi ML per predizione robusta |
| **Voting** | Strategia ensemble dove ogni algoritmo "vota" per la decisione finale |
| **Outlier** | Punto dati significativamente diverso dalla maggioranza |
| **Anomaly Score** | Valore numerico che quantifica quanto un punto è anomalo |
| **Path Length** | In Isolation Forest, numero di split per isolare un punto |
| **Centroid** | In K-Means, punto centrale rappresentativo di un cluster |
| **Noise Point** | In DBSCAN, punto in regione a bassa densità (anomalia) |
| **Z-Score Normalization** | Tecnica per normalizzare dati con mean=0 e std=1 |
| **Remediation** | Azioni correttive per mitigare una minaccia rilevata |
| **MSSP** | Managed Security Service Provider - fornitore servizi security per PMI |
| **Persistent Threats** | Minacce mantenute in memoria con retention time configurabile |
| **Singleton Pattern** | Design pattern per garantire singola istanza globale di una classe |

---

**Documento**: Documentazione Tecnica v2.0 (con ML, MSSP e Remediation)  
**Ultima Revisione**: Novembre 2024  
**Autore**: Sistema POC NetFlow  
**Novità v2.0**: 
- Integrazione completa algoritmi ML (Isolation Forest, K-Means, DBSCAN)
- Singleton pattern per sistema condiviso globale
- RemediationManager con database azioni correttive
- Vista MSSP integrata (tab, non pagina separata)
- Minacce persistenti con retention configurabile

Per domande o approfondimenti, consultare il codice sorgente con commenti inline dettagliati.