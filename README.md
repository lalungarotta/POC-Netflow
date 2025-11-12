# NetFlow Threat Detection System

Sistema di rilevamento automatico delle minacce informatiche basato sull'analisi del traffico di rete tramite protocollo NetFlow, progettato per Piccole e Medie Imprese (PMI).

## 📋 Panoramica

Questo progetto è una **Proof-of-Concept (POC)** completa che dimostra la fattibilità di un sistema di threat detection per PMI basato su:
- Analisi traffico NetFlow
- Machine Learning per anomaly detection
- Real-time monitoring e alerting
- **Vista MSSP integrata** per monitoraggio multi-cliente
- **Sistema di remediation** con azioni tecniche dettagliate
- **Minacce persistenti** con retention di 10 minuti

## ✨ Caratteristiche Principali

### Core Features
- ✅ **Simulazione Traffico NetFlow v5**: Genera traffico di rete realistico con pattern di attacco
- ✅ **Feature Engineering Automatico**: Estrae 19 features da ogni flusso per analisi ML
- ✅ **ML Anomaly Detection**: Algoritmi statistici + ML avanzati (Isolation Forest, K-Means, DBSCAN)
- ✅ **4 Tipi di Minacce Rilevate**:
  - DDoS Attack
  - Port Scanning
  - C2 Communication
  - Data Exfiltration
- ✅ **Dashboard Web Interattiva**: Next.js 15 + React 19 + TypeScript
- ✅ **Export Dati**: CSV per ML training, TXT per reportistica

### Novità v2.0 ⭐
- ✅ **Vista MSSP Integrata**: Dashboard multi-cliente per Managed Security Service Providers
- ✅ **Sistema di Remediation**: Azioni correttive dettagliate con comandi tecnici pronti all'uso
- ✅ **Minacce Persistenti**: Retention di 10 minuti per analisi post-incidente
- ✅ **Sistema Condiviso Globale**: Singleton pattern per persistenza stato tra tab
- ✅ **Monitoraggio 4 PMI**: Simulazione clienti con stati Sicuro/Attenzione/Critico
- ✅ **Panel Remediation**: Visualizzazione dettagliata con:
  - Livello di rischio (Critical/High/Medium/Low)
  - Azioni immediate con comandi iptables/firewall
  - Azioni follow-up (forensics, policy updates)
  - Misure preventive (best practices)

## 🚀 Quick Start

### Prerequisiti
- Node.js 18+ o Bun
- npm o bun package manager

### Installazione

```bash
# Clone del repository
git clone <repository-url>
cd netflow-threat-detection

# Installazione dipendenze
npm install
# oppure
bun install

# Avvio server di sviluppo
npm run dev
# oppure
bun dev
```

### Accesso Dashboard

Aprire il browser su `http://localhost:3000`

## 📖 Documentazione

### Documentazione Completa

- **[DOCUMENTAZIONE_FUNZIONALE.md](./DOCUMENTAZIONE_FUNZIONALE.md)**: Guida utente completa
  - Executive summary e obiettivi POC
  - Guida utente passo-passo
  - **Sezione Vista MSSP** con workflow operativo
  - **Sistema Remediation** con esempi pratici
  - Casi d'uso reali (inclusi scenari MSSP)
  - Interpretazione risultati
  - FAQ e troubleshooting

- **[DOCUMENTAZIONE_TECNICA.md](./DOCUMENTAZIONE_TECNICA.md)**: Documentazione tecnica dettagliata
  - Architettura sistema (4 agenti + remediation + singleton)
  - Algoritmi ML implementati
  - **Singleton Pattern** per sistema condiviso
  - **RemediationManager** architettura e API
  - **Minacce Persistenti** implementazione
  - Strutture dati
  - Performance metrics
  - Configuration avanzata

- **[README_POC.md](./README_POC.md)**: Overview POC e quick reference
  - Panoramica architettura
  - **Novità v2.0** dettagliate
  - Come utilizzare la POC
  - **Sistema Remediation** esempi per tipo minaccia
  - Configurazione avanzata
  - Roadmap sviluppi futuri

- **[ARCHITECTURE.md](./ARCHITECTURE.md)**: Architettura tecnica sistema
  - Design patterns (Pipeline + Singleton)
  - **SharedNetFlowSystemManager** dettagli implementazione
  - Dettaglio componenti e agenti
  - **RemediationManager** strutture dati
  - Frontend dashboard architettura
  - **Vista MSSP** componenti e state management
  - Performance e scalabilità

## 🎨 Utilizzo Dashboard

### 1. Avvio Sistema

1. Cliccare **"Avvia Sistema"** nella dashboard
2. Il sistema inizia a generare e analizzare traffico NetFlow
3. Minacce rilevate appaiono in tempo reale
4. **Stati PMI aggiornati automaticamente** (Vista MSSP)

### 2. Navigazione Tab

- **Minacce Rilevate**: Timeline cronologica di tutti gli alert
- **Vista MSSP** ⭐: 
  - Overview PMI monitorate con stati
  - Click su PMI → Vedere minacce attive
  - Click su minaccia → **Panel remediation completo**
- **Statistiche**: Metriche aggregate e grafici
- **Architettura**: Visualizzazione pipeline sistema
- **Export Dati**: Download log e dataset CSV

### 3. Sistema Remediation ⭐

**Workflow**:
1. Vista MSSP → Seleziona PMI in stato critico
2. Vedi lista minacce attive
3. **Click su minaccia specifica**
4. **Panel remediation si apre** con:
   - Livello di rischio
   - Azioni immediate (priorità massima)
   - **Comandi tecnici** da copiare/eseguire
   - Azioni follow-up
   - Misure preventive

**Esempio Panel DDoS**:
```
🎯 AZIONI DI REMEDIATION CONSIGLIATE
Minaccia: DDOS ATTACK

⚠️ LIVELLO DI RISCHIO: CRITICAL

🔴 AZIONI IMMEDIATE
┌─────────────────────────────────────┐
│ 🌐 Attiva Rate Limiting             │
│ 💻 COMANDO TECNICO:                 │
│ iptables -A INPUT -p tcp --dport 80 │
│   -m limit --limit 25/minute        │
│   --limit-burst 100 -j ACCEPT       │
└─────────────────────────────────────┘

📋 AZIONI DI FOLLOW-UP
- Analisi Forensics dei log
- Revisione ACL

🛡️ MISURE PREVENTIVE
✓ Implementare firewall con anti-DDoS
✓ CDN e load balancer
```

## 🏗️ Architettura

### Pipeline a 4 Agenti

```
┌─────────────┐   ┌─────────────┐   ┌─────────────┐   ┌─────────────┐
│  NetFlow    │   │  Collector  │   │ ML Detector │   │   Threat    │
│  Simulator  │──▶│    Agent    │──▶│   (Hybrid)  │──▶│   Logger    │
└─────────────┘   └─────────────┘   └─────────────┘   └─────────────┘
  Genera            Feature             Rule-based        Log + Export
  traffico          Engineering         + ML Ensemble
```

### Componenti Aggiuntivi v2.0 ⭐

```
┌──────────────────────────────────────────────┐
│  SharedNetFlowSystemManager (Singleton)      │
│  ├── system: NetFlowSystem                   │
│  └── remediationManager: RemediationManager  │
└──────────────────────────────────────────────┘
          ↓                    ↓
    [Dashboard]          [Vista MSSP]
          ↓                    ↓
  [Persistent Threats]  [Remediation Panel]
```

## 📊 Minacce Rilevate

### 1. DDoS Attack
- Pattern: Molti flussi verso stesso IP target
- Detection: SYN flood, pacchetti piccoli, alto volume
- **Remediation**: Rate limiting, blocco IP sorgenti, DDoS mitigation service

### 2. Port Scanning
- Pattern: Scansione molte porte da stesso IP
- Detection: Alta entropia porte, pacchetti SYN
- **Remediation**: Blocco IP scanner, monitoring target, hardening firewall

### 3. C2 Communication
- Pattern: Beaconing regolare verso server C2
- Detection: Intervalli fissi, porte sospette
- **Remediation**: Isolamento host, blocco C2 server, memory dump, incident response

### 4. Data Exfiltration
- Pattern: Trasferimento dati anomalo
- Detection: Bandwidth elevato, connessioni lunghe
- **Remediation**: Blocco connessione, isolamento endpoint, data breach assessment

## 🛠️ Stack Tecnologico

- **Frontend**: Next.js 15, React 19, TypeScript
- **UI**: Tailwind CSS v4, shadcn/ui, Lucide Icons
- **ML**: Isolation Forest, K-Means, DBSCAN (threshold-based + ensemble voting)
- **Architecture**: Singleton pattern, Pipeline pattern
- **State Management**: React hooks + global singleton
- **Export**: CSV, TXT, JSON

## 🎯 Target Utenti

### PMI (Piccole e Medie Imprese)
- 20-200 dipendenti
- Budget cybersecurity limitato
- Nessun team security dedicato
- Necessità compliance (GDPR, NIS2)

### MSSP (Managed Security Service Providers) ⭐
- Security Operations Center (SOC)
- Gestione multi-cliente
- Incident response guidato
- Reportistica automatica
- Playbook integrati

### IT Consultant
- Audit sicurezza clienti PMI
- Assessment rete
- Training team IT
- Implementazione soluzioni security

## 📈 Performance

- **Throughput**: ~50-100 flussi/secondo
- **Latency Detection**: < 2 secondi
- **Memoria**: ~55MB (10k flussi + ML models)
- **ML Training**: ~450ms (one-time)
- **ML Prediction**: ~5ms per flusso
- **Remediation Lookup**: ~1ms
- **Persistent Threats Retention**: 10 minuti

## 🔄 Roadmap

### v2.0 (Completata) ✅
- ✅ Vista MSSP integrata
- ✅ Sistema remediation
- ✅ Minacce persistenti
- ✅ Singleton pattern

### v3.0 (Future)
- [ ] Real NetFlow collector (UDP 2055)
- [ ] Database backend (TimescaleDB)
- [ ] Multi-site support
- [ ] Authentication & RBAC
- [ ] Email/Slack alerting
- [ ] API REST
- [ ] Threat intelligence feeds

### v4.0 (Vision)
- [ ] Advanced ML (training su dati reali)
- [ ] Geographic visualization
- [ ] Predictive analytics
- [ ] Autonomous response
- [ ] Multi-tenant SaaS

## 📝 Licenza

Open Source

## 🤝 Contributi

Contributi benvenuti! Vedere documentazione per dettagli architettura.

## 📞 Supporto

Per domande o supporto:
- Vedere documentazione completa in `/docs`
- Consultare FAQ in DOCUMENTAZIONE_FUNZIONALE.md
- Controllare ARCHITECTURE.md per dettagli tecnici

---

**Versione**: 2.0.0  
**Stato**: POC Completa con Vista MSSP e Remediation  
**Data**: Novembre 2024