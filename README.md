# PCAP / PCAPNG Traffic Analyzer & AI Q&A Dashboard

A network packet analysis web application built with Python, Streamlit, Plotly, and Scapy. The dashboard combines local packet inspection, multi-segment HTTP transaction reassembly with grounded Google Gemini Q&A, and bidirectional TCP/UDP flow and behavioral analytics in a single unified interface with two complementary analysis tabs: **HTTP Analysis** and **General Flow Analysis**.

---

## Architectural Security Guarantee

**Raw PCAP/PCAPNG capture files are never sent to external models.**

1. All packet decoding, HTTP session reassembly (`pcap_parser.py`), and bidirectional flow/feature extraction (`flow_analyzer.py`) execute locally on the host using `Scapy`.
2. When using the AI Q&A assistant in the HTTP Analysis tab, only sanitized, structured JSON summaries of extracted HTTP transactions are supplied as retrieval-augmented generation (RAG) context to the Gemini API prompt.
3. General Flow Analysis, feature extraction, and behavioral summaries run 100% locally with zero external API dependencies.

```mermaid
flowchart TD
    subgraph LocalMachine ["Local Host (Zero Raw Packet Transmission)"]
        A["Network Capture (.pcap / .pcapng)"] --> B["HTTP Parser (pcap_parser.py)"]
        A --> F1["Flow Analyzer (flow_analyzer.py)"]
        B --> C["Protocol Metrics & HTTP Transactions"]
        F1 --> F2["Bidirectional 5-Tuple Flows, Packet Vectors & Behavioral Metrics"]
        C --> UI["Streamlit Dashboard (app.py)"]
        F2 --> UI
        C --> G["RAG Serializer (Sanitized JSON Context)"]
    end

    subgraph GeminiAI ["Google Gemini Cloud API (Optional — HTTP Q&A Only)"]
        G --> H["Prompt Construction: System Rules + JSON Data + Query"]
        UserQuery["User Question (English or Hebrew)"] --> H
        H --> Model["Gemini Model (gemini-3-flash-preview)"]
        Model --> Answer["Grounded Response (Citing Frame # & Timestamps)"]
    end

    Answer --> UI
```

---

## Key Capabilities

### Tab 1: HTTP Analysis
- **Capture Ingestion & Baseline Metrics:** Supports `.pcap` and `.pcapng` uploads (plus built-in sample captures). Computes total packet count, start/end timestamps, duration, protocol distribution (Plotly donut chart), and most active IP endpoints (Top Talkers).
- **Multi-Segment HTTP Transaction Reassembly & Deep Inspector:** Matches HTTP requests to responses via TCP 4-tuple tracking and `Content-Length` reassembly. Tracks both the initial response header frame (TTFB) and the final reassembled completion frame (matching Wireshark), and provides a Deep Transaction Inspector for full headers, decoded payloads, and TCP timing.
- **Error Highlighting & Sidebar Filtering:** Color-codes HTTP rows by status class (green for 2xx, yellow for 3xx, red for 4xx/5xx) and provides sidebar filters for Status Code, HTTP Method, Host, URI search, and an Errors-Only toggle.
- **Bilingual AI Q&A Engine (Google Gemini RAG):** Supports natural language queries in English and Hebrew via `google-genai` (`gemini-3-flash-preview`), strictly grounded in the extracted JSON dataset with mandatory Request/Response Frame Number citations and explicit negative reporting to prevent hallucinations.

### Tab 2: General Flow Analysis
- **Bidirectional 5-Tuple Flow Grouping & Client-Server Detection:** Groups all TCP and UDP traffic (IPv4 and IPv6) using a canonical key `(protocol, min((src_ip, src_port), (dst_ip, dst_port)), max((src_ip, src_port), (dst_ip, dst_port)))`, cleanly supporting loopback captures (`127.0.0.1`) via port differentiation. Identifies Client vs. Server authoritatively from TCP `SYN` (without `ACK`), falling back to the first observed packet for UDP or mid-stream TCP. Includes inline multi-select filters (Protocol, Port, IP Address, Minimum Packets) with synchronized single-row table selection.
- **Fixed-Length 30-Packet Feature Extraction:** Extracts chronological sequences of `Packet Size (Bytes)`, `Direction` (`1` = Client -> Server, `-1` = Server -> Client, `0` = Zero-padded), and `IAT (sec)` (Inter-Arrival Time rounded to 6 decimals; `0.0` at index 0), padding shorter flows to 30 slots with zero-padding. Uses a consistent Blue / Orange / Gray visual palette across the styled table and Plotly bar chart, paired with a multi-select direction filter and an aggregate scope toggle (`First 30 Packets Only` default vs. `Full Flow`).
- **Local Behavioral & Protocol Analytics:** Synchronized with the active scope toggle and computed locally using Python's built-in `statistics` module:
  - **Byte Asymmetry Ratio:** Normalized volume balance in `[-1.0, +1.0]` (`Server-Dominated`, `Balanced`, or `Client-Dominated`).
  - **Burst Analysis:** Contiguous same-direction packet runs (`Burst Count`, `Avg Burst Size`, `Max Burst Size`).
  - **IAT Timing Statistics:** `Mean IAT`, population `IAT Std Dev`, and `Max Idle Gap` across consecutive packet intervals (excluding packet 0).
  - **TCP Control Flags & Pure-ACK Ratio:** Counts of `SYN`, `PSH`, `FIN`, `RST`, and zero-payload `Pure ACK` packets (rendered as a Plotly bar chart for TCP; gracefully reported as N/A for UDP).
  - **Rule-Based Behavioral Summary:** Automated 1-2 sentence natural language interpretation of volume balance, burst pattern, timing pace, and transport lifecycle (100% local, no LLM/API).

---

## Visual Walkthrough

### HTTP Analysis

#### Capture Overview & Protocol Distribution
![Capture Overview & Protocol Distribution](screenshots/01_dashboard_overview.png)

#### Reassembled HTTP Transactions & Error Highlighting
![Reassembled HTTP Transactions](screenshots/02_http_transactions_table.png)

#### Deep Transaction Inspector
![Deep Transaction Inspector](screenshots/03_transaction_inspector.png)

#### AI Q&A Assistant with Frame Evidence Citations
![AI Q&A Assistant](screenshots/04_ai_assistant_qa.png)

### General Flow Analysis

#### Flow Selection, Multi-Select Filters & Overview
![Flow Selection and Overview](docs/screenshots/v2_section11_flows.png)

#### First 30 Packets Feature Vector & Directional Aggregates
![First 30 Packets Feature Vector](docs/screenshots/v2_section12_basic_features.png)

#### Behavioral & Protocol Analytics with Automated Summary
![Behavioral and Protocol Analytics](docs/screenshots/v2_section13_custom_features.png)

---

## Project Structure

```text
PCAP-Analyzer/
├── app.py                  # Streamlit dashboard UI (HTTP Analysis & General Flow Analysis tabs), Plotly charts, Gemini RAG
├── pcap_parser.py          # Scapy packet parser, TCP stream tracking, multi-segment HTTP transaction reassembly
├── flow_analyzer.py        # Bidirectional 5-tuple flow extraction, 30-packet vectors, behavioral metrics & summary
├── generate_sample.py      # Generator script creating sample PCAP and PCAPNG test captures
├── sample.pcap             # Built-in sample capture (19 packets, 5 HTTP transactions, 6 TCP/UDP flows)
├── sample.pcapng           # Built-in sample capture in PCAPNG format
├── requirements.txt        # Python package dependencies
├── .gitignore              # Git exclusion rules (.env, __pycache__, virtual environments)
├── .env.example            # Environment variable template for GEMINI_API_KEY
├── README.md               # Project documentation and setup guide
├── TESTING_GUIDE.md        # Step-by-step verification guide for HTTP analysis and Q&A scenarios
├── screenshots/            # HTTP Analysis interface screenshots
└── docs/
    └── screenshots/        # General Flow Analysis interface screenshots
```

---

## Getting Started

### 1. Prerequisites
- Python 3.10 or higher.
- Optional: A Google Gemini API key (free from [Google AI Studio](https://aistudio.google.com/)) for the HTTP AI Q&A assistant.

### 2. Installation
Navigate to the project directory and install dependencies:
```bash
python -m pip install -r requirements.txt
```

### 3. API Key Configuration (Optional — HTTP AI Q&A Only)
The file `.env.example` in this repository is a template only. Do not put real keys in it.

To enable the AI Q&A assistant:
1. Create a local `.env` file (excluded from Git via `.gitignore`).
2. Add your Gemini API key:
   ```env
   GEMINI_API_KEY=your_actual_gemini_api_key_here
   ```
*(Alternatively, enter your key directly into the sidebar field inside the dashboard. All local HTTP charts/tables and all General Flow Analysis features work 100% locally without an API key).*

### 4. Running the Application
```bash
python -m streamlit run app.py
```
Open your browser at `http://localhost:8501`.

---

## Verification & Sample Captures

Built-in sample captures (`sample.pcap` and `sample.pcapng`) are available directly via the sidebar buttons for instant exploration. Detailed verification walkthroughs for HTTP latency, host filtering, status-code inspection, TCP stream debugging, and LLM hallucination prevention are documented in [TESTING_GUIDE.md](TESTING_GUIDE.md).
