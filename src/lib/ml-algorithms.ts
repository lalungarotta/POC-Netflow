// Advanced ML Algorithms for NetFlow Anomaly Detection
// Implements: Isolation Forest, K-Means Clustering, and DBSCAN

import { kmeans } from 'ml-kmeans';
import { DBSCAN } from 'density-clustering';
import { Matrix } from 'ml-matrix';
import { FlowFeatures } from './netflow-collector';

// ============================================================================
// ISOLATION FOREST
// ============================================================================

/**
 * Isolation Forest - Unsupervised anomaly detection
 * 
 * Principio: Le anomalie sono "facili da isolare" perché hanno caratteristiche
 * distinte dalla maggioranza. L'algoritmo costruisce alberi di decisione casuali
 * e misura quanti split servono per isolare un punto.
 * 
 * Anomalie = pochi split necessari (path corto)
 * Normali = molti split necessari (path lungo)
 */
export class IsolationForest {
  private trees: IsolationTree[] = [];
  private numTrees: number;
  private sampleSize: number;
  private threshold: number;

  constructor(
    numTrees: number = 100,
    sampleSize: number = 256,
    threshold: number = 0.6
  ) {
    this.numTrees = numTrees;
    this.sampleSize = sampleSize;
    this.threshold = threshold;
  }

  /**
   * Training su dataset normale per imparare pattern normali
   */
  train(features: number[][]): void {
    this.trees = [];
    
    for (let i = 0; i < this.numTrees; i++) {
      // Sample casuale dei dati
      const sample = this.randomSample(features, this.sampleSize);
      
      // Costruisci albero di isolamento
      const tree = this.buildTree(sample, 0, Math.ceil(Math.log2(this.sampleSize)));
      this.trees.push(tree);
    }
  }

  /**
   * Predizione: calcola anomaly score per ogni punto
   * Score alto = anomalia, score basso = normale
   */
  predict(features: number[][]): number[] {
    return features.map(point => this.anomalyScore(point));
  }

  /**
   * Calcola anomaly score per singolo punto
   */
  private anomalyScore(point: number[]): number {
    // Calcola path length medio su tutti gli alberi
    const avgPathLength = this.trees.reduce((sum, tree) => {
      return sum + this.pathLength(point, tree, 0);
    }, 0) / this.numTrees;

    // Normalizza con expected path length
    const c = this.expectedPathLength(this.sampleSize);
    const score = Math.pow(2, -avgPathLength / c);

    return score;
  }

  /**
   * Costruisce albero di isolamento ricorsivamente
   */
  private buildTree(
    data: number[][],
    depth: number,
    maxDepth: number
  ): IsolationTree {
    // Caso base: nodo foglia
    if (depth >= maxDepth || data.length <= 1) {
      return {
        type: 'leaf',
        size: data.length,
      };
    }

    // Scegli feature casuale
    const numFeatures = data[0].length;
    const splitFeature = Math.floor(Math.random() * numFeatures);

    // Trova min/max per quella feature
    const values = data.map(point => point[splitFeature]);
    const min = Math.min(...values);
    const max = Math.max(...values);

    // Scegli split point casuale
    const splitValue = min + Math.random() * (max - min);

    // Partiziona dati
    const left = data.filter(point => point[splitFeature] < splitValue);
    const right = data.filter(point => point[splitFeature] >= splitValue);

    return {
      type: 'internal',
      splitFeature,
      splitValue,
      left: this.buildTree(left, depth + 1, maxDepth),
      right: this.buildTree(right, depth + 1, maxDepth),
    };
  }

  /**
   * Calcola lunghezza path per raggiungere foglia
   */
  private pathLength(
    point: number[],
    tree: IsolationTree,
    currentDepth: number
  ): number {
    if (tree.type === 'leaf') {
      // Aggiungi adjustment per nodi foglia con multiple istanze
      return currentDepth + this.expectedPathLength(tree.size);
    }

    if (point[tree.splitFeature!] < tree.splitValue!) {
      return this.pathLength(point, tree.left!, currentDepth + 1);
    } else {
      return this.pathLength(point, tree.right!, currentDepth + 1);
    }
  }

  /**
   * Expected path length per BST di n elementi
   */
  private expectedPathLength(n: number): number {
    if (n <= 1) return 0;
    const H = Math.log(n - 1) + 0.5772156649; // Eulero-Mascheroni constant
    return 2 * H - (2 * (n - 1) / n);
  }

  /**
   * Sample casuale senza replacement
   */
  private randomSample(data: number[][], size: number): number[][] {
    const shuffled = [...data].sort(() => Math.random() - 0.5);
    return shuffled.slice(0, Math.min(size, data.length));
  }

  isAnomaly(score: number): boolean {
    return score > this.threshold;
  }
}

interface IsolationTree {
  type: 'leaf' | 'internal';
  size?: number;
  splitFeature?: number;
  splitValue?: number;
  left?: IsolationTree;
  right?: IsolationTree;
}

// ============================================================================
// K-MEANS CLUSTERING
// ============================================================================

/**
 * K-Means Clustering - Unsupervised clustering
 * 
 * Principio: Raggruppa dati simili in K cluster. Punti distanti da tutti
 * i cluster sono potenziali anomalie.
 * 
 * Utilizzo: Identifica pattern di traffico normale (cluster grandi) vs
 * traffico anomalo (punti isolati lontani da cluster)
 */
export class KMeansClustering {
  private model: any = null;
  private clusterCenters: number[][] = [];
  private clusterSizes: number[] = [];
  private threshold: number;

  constructor(private k: number = 5, threshold: number = 2.5) {
    this.threshold = threshold;
  }

  /**
   * Training: trova K cluster nel traffico normale
   */
  train(features: number[][]): void {
    if (features.length < this.k) {
      console.warn(`Not enough samples (${features.length}) for ${this.k} clusters`);
      return;
    }

    // Esegui K-means
    const result = kmeans(features, this.k, {
      initialization: 'kmeans++',
      maxIterations: 100,
    });

    this.model = result;
    this.clusterCenters = result.centroids;

    // Calcola dimensione cluster (per identificare cluster outlier)
    this.clusterSizes = new Array(this.k).fill(0);
    result.clusters.forEach((cluster: number) => {
      this.clusterSizes[cluster]++;
    });
  }

  /**
   * Predizione: calcola distanza da cluster più vicino
   * Distanza alta = anomalia
   */
  predict(features: number[][]): number[] {
    if (!this.model) {
      throw new Error('Model not trained');
    }

    return features.map(point => {
      // Trova distanza minima da tutti i centroidi
      const distances = this.clusterCenters.map(center =>
        this.euclideanDistance(point, center)
      );
      return Math.min(...distances);
    });
  }

  /**
   * Assegna punto al cluster più vicino
   */
  assignCluster(point: number[]): number {
    const distances = this.clusterCenters.map(center =>
      this.euclideanDistance(point, center)
    );
    return distances.indexOf(Math.min(...distances));
  }

  /**
   * Distanza euclidea tra due punti
   */
  private euclideanDistance(a: number[], b: number[]): number {
    return Math.sqrt(
      a.reduce((sum, val, i) => sum + Math.pow(val - b[i], 2), 0)
    );
  }

  isAnomaly(distance: number): boolean {
    return distance > this.threshold;
  }

  getClusterInfo() {
    return {
      centers: this.clusterCenters,
      sizes: this.clusterSizes,
      numClusters: this.k,
    };
  }
}

// ============================================================================
// DBSCAN CLUSTERING
// ============================================================================

/**
 * DBSCAN - Density-Based Spatial Clustering
 * 
 * Principio: Cluster basati su densità. Punti in regioni a bassa densità
 * sono classificati come noise/outlier (anomalie).
 * 
 * Parametri:
 * - epsilon: raggio di vicinanza
 * - minPoints: minimo punti per formare cluster denso
 * 
 * Vantaggi: Non richiede specificare numero cluster, trova automaticamente
 * outlier come "noise points"
 */
export class DBSCANClustering {
  private dbscan: DBSCAN;
  private clusters: number[][] = [];
  private noise: number[] = [];

  constructor(
    private epsilon: number = 0.5,
    private minPoints: number = 5
  ) {
    this.dbscan = new DBSCAN();
  }

  /**
   * Training: identifica cluster e noise points
   */
  train(features: number[][]): void {
    // Esegui DBSCAN
    const clusters = this.dbscan.run(
      features,
      this.epsilon,
      this.minPoints
    );

    this.clusters = clusters;

    // Identifica noise points (punti non assegnati a nessun cluster)
    const clusteredPoints = new Set(clusters.flat());
    this.noise = features
      .map((_, idx) => idx)
      .filter(idx => !clusteredPoints.has(idx));
  }

  /**
   * Predizione: verifica se punto è noise (anomalia)
   */
  predict(features: number[][]): boolean[] {
    return features.map((point, idx) => this.isNoisePoint(point, idx));
  }

  /**
   * Verifica se punto è noise (lontano da cluster densi)
   */
  private isNoisePoint(point: number[], idx: number): boolean {
    // Se era nel training set e identificato come noise
    if (this.noise.includes(idx)) {
      return true;
    }

    // Per nuovi punti: verifica densità di vicinato
    // Se ha meno di minPoints vicini entro epsilon → noise
    return false; // Implementazione semplificata
  }

  getNoisePoints(): number[] {
    return this.noise;
  }

  getClusters(): number[][] {
    return this.clusters;
  }

  getClusterStats() {
    return {
      numClusters: this.clusters.length,
      clusterSizes: this.clusters.map(c => c.length),
      numNoise: this.noise.length,
      noiseRatio: this.noise.length / (this.clusters.flat().length + this.noise.length),
    };
  }
}

// ============================================================================
// ML FEATURE EXTRACTOR
// ============================================================================

/**
 * Estrae features numeriche da FlowFeatures per algoritmi ML
 */
export class MLFeatureExtractor {
  /**
   * Converte FlowFeatures in vettore numerico per ML
   */
  static extract(flow: FlowFeatures): number[] {
    return [
      flow.packets,
      flow.bytes,
      flow.duration,
      flow.bytesPerPacket,
      flow.packetsPerSecond,
      flow.bytesPerSecond,
      flow.srcPort,
      flow.dstPort,
      flow.protocol,
      flow.tcpFlags,
      flow.srcAddrFrequency,
      flow.dstAddrFrequency,
      flow.srcPortEntropy,
      flow.dstPortEntropy,
      flow.flowDurationMs,
    ];
  }

  /**
   * Estrae batch di features
   */
  static extractBatch(flows: FlowFeatures[]): number[][] {
    return flows.map(flow => this.extract(flow));
  }

  /**
   * Normalizza features (z-score normalization)
   */
  static normalize(features: number[][]): {
    normalized: number[][];
    mean: number[];
    std: number[];
  } {
    const numFeatures = features[0]?.length || 0;
    const mean = new Array(numFeatures).fill(0);
    const std = new Array(numFeatures).fill(0);

    // Calcola media
    features.forEach(point => {
      point.forEach((val, i) => {
        mean[i] += val;
      });
    });
    mean.forEach((_, i) => {
      mean[i] /= features.length;
    });

    // Calcola standard deviation
    features.forEach(point => {
      point.forEach((val, i) => {
        std[i] += Math.pow(val - mean[i], 2);
      });
    });
    std.forEach((_, i) => {
      std[i] = Math.sqrt(std[i] / features.length);
    });

    // Normalizza
    const normalized = features.map(point =>
      point.map((val, i) => {
        const s = std[i] || 1; // Evita divisione per zero
        return (val - mean[i]) / s;
      })
    );

    return { normalized, mean, std };
  }

  /**
   * Applica normalizzazione con parametri salvati
   */
  static applyNormalization(
    features: number[][],
    mean: number[],
    std: number[]
  ): number[][] {
    return features.map(point =>
      point.map((val, i) => {
        const s = std[i] || 1;
        return (val - mean[i]) / s;
      })
    );
  }
}

// ============================================================================
// ML ENSEMBLE DETECTOR
// ============================================================================

/**
 * Combina tutti e tre gli algoritmi ML per detection robusto
 */
export interface MLDetectionResult {
  isAnomaly: boolean;
  confidence: number;
  scores: {
    isolationForest: number;
    kMeans: number;
    dbscan: boolean;
  };
  method: 'isolation_forest' | 'kmeans' | 'dbscan' | 'ensemble';
}

export class MLEnsembleDetector {
  private isolationForest: IsolationForest;
  private kMeans: KMeansClustering;
  private dbscan: DBSCANClustering;
  private isTrained: boolean = false;
  private normalizationParams: { mean: number[]; std: number[] } | null = null;

  constructor() {
    this.isolationForest = new IsolationForest(100, 256, 0.6);
    this.kMeans = new KMeansClustering(5, 2.5);
    this.dbscan = new DBSCANClustering(0.5, 5);
  }

  /**
   * Training su traffico normale (baseline)
   */
  train(normalFlows: FlowFeatures[]): void {
    if (normalFlows.length < 100) {
      console.warn('Insufficient training data for ML algorithms');
      return;
    }

    // Estrai features numeriche
    const features = MLFeatureExtractor.extractBatch(normalFlows);

    // Normalizza
    const { normalized, mean, std } = MLFeatureExtractor.normalize(features);
    this.normalizationParams = { mean, std };

    // Training di tutti gli algoritmi
    console.log('Training Isolation Forest...');
    this.isolationForest.train(normalized);

    console.log('Training K-Means...');
    this.kMeans.train(normalized);

    console.log('Training DBSCAN...');
    this.dbscan.train(normalized);

    this.isTrained = true;
    console.log('ML training completed');
  }

  /**
   * Predizione ensemble: combina risultati di tutti gli algoritmi
   */
  predict(flow: FlowFeatures): MLDetectionResult {
    if (!this.isTrained || !this.normalizationParams) {
      return {
        isAnomaly: false,
        confidence: 0,
        scores: { isolationForest: 0, kMeans: 0, dbscan: false },
        method: 'ensemble',
      };
    }

    // Estrai e normalizza features
    const features = MLFeatureExtractor.extract(flow);
    const normalized = MLFeatureExtractor.applyNormalization(
      [features],
      this.normalizationParams.mean,
      this.normalizationParams.std
    )[0];

    // Predizioni individuali
    const ifScore = this.isolationForest.predict([normalized])[0];
    const kmeansDistance = this.kMeans.predict([normalized])[0];
    const dbscanNoise = this.dbscan.predict([normalized])[0];

    // Combina risultati (voting ensemble)
    const ifAnomaly = this.isolationForest.isAnomaly(ifScore);
    const kmeansAnomaly = this.kMeans.isAnomaly(kmeansDistance);
    const dbscanAnomaly = dbscanNoise;

    // Almeno 2 algoritmi su 3 devono concordare
    const votes = [ifAnomaly, kmeansAnomaly, dbscanAnomaly].filter(v => v).length;
    const isAnomaly = votes >= 2;

    // Confidence basato su agreement
    const confidence = votes / 3;

    // Determina metodo dominante
    let method: MLDetectionResult['method'] = 'ensemble';
    if (votes === 3) method = 'ensemble';
    else if (ifAnomaly && kmeansAnomaly) method = 'isolation_forest';
    else if (ifAnomaly && dbscanAnomaly) method = 'dbscan';
    else if (kmeansAnomaly && dbscanAnomaly) method = 'kmeans';

    return {
      isAnomaly,
      confidence,
      scores: {
        isolationForest: ifScore,
        kMeans: kmeansDistance,
        dbscan: dbscanAnomaly,
      },
      method,
    };
  }

  /**
   * Batch prediction
   */
  predictBatch(flows: FlowFeatures[]): MLDetectionResult[] {
    return flows.map(flow => this.predict(flow));
  }

  getTrainingStatus() {
    return {
      isTrained: this.isTrained,
      hasNormalization: this.normalizationParams !== null,
    };
  }
}