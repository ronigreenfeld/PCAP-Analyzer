"""
app.py - Streamlit Frontend and AI Q&A Dashboard for PCAP/PCAPNG HTTP Analysis.
Strictly abides by system constraints: Raw packet bytes are parsed locally via Scapy;
only structured JSON/Markdown context is passed to the Gemini LLM.
"""

import os
import tempfile
import importlib
from dotenv import load_dotenv
import pandas as pd
import plotly.express as px
import streamlit as st
import streamlit.components.v1 as components
from google import genai
from google.genai import types

import pcap_parser
importlib.reload(pcap_parser)
from pcap_parser import parse_pcap, serialize_transactions_for_rag

import flow_analyzer
importlib.reload(flow_analyzer)
from flow_analyzer import (
    extract_flows,
    extract_basic_features,
    extract_custom_features,
    summarize_flow_behavior,
)

# Load environment variables from .env if present (force reload to pick up changes)
load_dotenv(override=True)

# ---------------------------------------------------------
# Streamlit Page Setup
# ---------------------------------------------------------
st.set_page_config(
    page_title="PCAP/PCAPNG HTTP Analyzer & AI Dashboard",
    page_icon="🔍",
    layout="wide",
    initial_sidebar_state="expanded",
)

# Custom Styling for modern look and clear error badges
# Scoped strictly to app elements so Glide Data Grid's #portal overlay is unaffected
st.markdown("""
<style>
    .metric-card {
        background-color: #f8f9fa;
        border-radius: 8px;
        padding: 12px;
        border: 1px solid #e9ecef;
    }
    .badge-error {
        color: #dc3545;
        font-weight: bold;
    }
    .badge-ok {
        color: #28a745;
        font-weight: bold;
    }
    .stAlert {
        border-radius: 8px;
    }
    /* Keep Glide Data Grid portal strictly LTR and unobtrusive */
    #portal {
        direction: ltr;
    }
</style>
""", unsafe_allow_html=True)

# Dismiss Glide Data Grid's floating cell overlay (#portal) whenever the Streamlit page scrolls,
# preventing double-clicked cell popups from detaching and following the viewport on scroll.
components.html(
    """
    <script>
    (function() {
        const parentWin = window.parent;
        const parentDoc = parentWin.document;
        if (!parentWin || !parentDoc || parentWin.__gdgPortalScrollFixAttached) {
            return;
        }
        parentWin.__gdgPortalScrollFixAttached = true;

        function dismissGridOverlay(event) {
            const portal = parentDoc.getElementById("portal");
            if (!portal || portal.childElementCount === 0) {
                return;
            }
            // Ignore scroll events originating inside the overlay itself
            if (event && event.target && event.target instanceof parentWin.Node && portal.contains(event.target)) {
                return;
            }
            if (parentDoc.activeElement && portal.contains(parentDoc.activeElement)) {
                parentDoc.activeElement.blur();
            }
            parentDoc.dispatchEvent(
                new parentWin.KeyboardEvent("keydown", {
                    key: "Escape",
                    code: "Escape",
                    keyCode: 27,
                    bubbles: true,
                    cancelable: true
                })
            );
            parentDoc.body.dispatchEvent(
                new parentWin.PointerEvent("pointerdown", {
                    bubbles: true,
                    cancelable: true
                })
            );
        }

        // Capture-phase scroll listener catches scrolling on Streamlit's [data-testid="stMain"] container
        parentDoc.addEventListener("scroll", dismissGridOverlay, true);
        parentWin.addEventListener("scroll", dismissGridOverlay, true);
        parentWin.addEventListener("resize", dismissGridOverlay, true);
    })();
    </script>
    """,
    height=0,
)


# ---------------------------------------------------------
# Session State Initialization
# ---------------------------------------------------------
if "pcap_data" not in st.session_state:
    st.session_state["pcap_data"] = None

if "chat_messages" not in st.session_state:
    st.session_state["chat_messages"] = []

if "loaded_file_name" not in st.session_state:
    st.session_state["loaded_file_name"] = None


# ---------------------------------------------------------
# Helper Functions
# ---------------------------------------------------------
def process_pcap_file(file_bytes: bytes, filename: str):
    """Saves bytes to temporary file, parses with Scapy, and updates session state."""
    suffix = ".pcapng" if filename.lower().endswith(".pcapng") else ".pcap"
    with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as tmp:
        tmp.write(file_bytes)
        tmp_path = tmp.name

    try:
        with st.spinner(f"Analyzing {filename} with Scapy (Reassembling TCP, HTTP & General Flows)..."):
            result = parse_pcap(tmp_path)
            result["flows"] = extract_flows(tmp_path)
            st.session_state["pcap_data"] = result
            st.session_state["loaded_file_name"] = filename
            st.session_state["chat_messages"] = []  # Reset chat for new file
            for stale_key in (
                "_last_table_selected_tx",
                "inspector_selectbox",
                "_last_flow_table_selected",
                "flow_selectbox",
                "v2_filter_protocol",
                "v2_filter_ports_multi",
                "v2_filter_ips_multi",
                "v2_filter_min_pkts",
                "v2_seq_direction_filter",
            ):
                st.session_state.pop(stale_key, None)
    except Exception as e:
        st.error(f"Error parsing capture file: {e}")
    finally:
        if os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except Exception:
                pass


def style_status_codes(row):
    """Highlight HTTP error status codes (4xx and 5xx) visually in the DataFrame."""
    code = row.get("Status Code")
    if pd.notna(code):
        try:
            val = int(code)
            if 400 <= val < 500:
                # 4xx Client Error - light soft red/orange
                return ["background-color: rgba(255, 107, 107, 0.22); color: #c92a2a; font-weight: 600;"] * len(row)
            elif val >= 500:
                # 5xx Server Error - stronger reddish tint
                return ["background-color: rgba(224, 49, 49, 0.30); color: #a61e4d; font-weight: 700;"] * len(row)
            elif 200 <= val < 300:
                # 2xx Success - subtle green
                return ["background-color: rgba(64, 192, 87, 0.12); color: #2b8a3e;"] * len(row)
            elif 300 <= val < 400:
                # 3xx Redirect - subtle yellow
                return ["background-color: rgba(250, 176, 5, 0.15); color: #d9480f;"] * len(row)
        except (ValueError, TypeError):
            pass
    return [""] * len(row)


def style_packet_direction(row):
    """Apply subtle row tinting for the 30-packet table based on packet Direction.

    Color mapping matches the Section 12 Plotly bar chart (Blue / Orange / Gray):
      -  1 (Client -> Server): subtle blue
      - -1 (Server -> Client): subtle orange
      -  0 (Zero-Padded):      subtle gray
    """
    direction = row.get("Direction")
    if direction == 1:
        return ["background-color: rgba(31, 119, 180, 0.12); color: #154360;"] * len(row)
    if direction == -1:
        return ["background-color: rgba(255, 127, 14, 0.14); color: #9c4a00;"] * len(row)
    if direction == 0:
        return ["background-color: rgba(160, 174, 192, 0.15); color: #718096;"] * len(row)
    return [""] * len(row)


# ---------------------------------------------------------
# Sidebar: File Upload, Demo, Settings & Filters
# ---------------------------------------------------------
with st.sidebar:
    st.title("⚙️ Control Panel")

    # 1. PCAP Upload & Demo
    st.subheader("📁 Packet Capture File")
    uploaded_file = st.file_uploader(
        "Upload a .pcap or .pcapng file",
        type=["pcap", "pcapng"],
        help="Upload network trace for local Scapy analysis."
    )

    if uploaded_file is not None:
        # Allow force re-analyzing the file
        if st.button("🔄 Re-process Uploaded File", use_container_width=True):
            file_bytes = uploaded_file.getvalue()
            process_pcap_file(file_bytes, uploaded_file.name)
            st.rerun()

        if st.session_state["loaded_file_name"] != uploaded_file.name:
            file_bytes = uploaded_file.getvalue()
            process_pcap_file(file_bytes, uploaded_file.name)

    sample_pcap_path = os.path.join(os.path.dirname(__file__), "sample.pcap")
    if os.path.exists(sample_pcap_path):
        col_demo1, col_demo2 = st.columns(2)
        with col_demo1:
            if st.button("🚀 Load Sample PCAP", use_container_width=True):
                with open(sample_pcap_path, "rb") as f:
                    process_pcap_file(f.read(), "sample.pcap")
                st.rerun()
        with col_demo2:
            sample_pcapng_path = os.path.join(os.path.dirname(__file__), "sample.pcapng")
            if os.path.exists(sample_pcapng_path):
                if st.button("📄 Sample PCAPNG", use_container_width=True):
                    with open(sample_pcapng_path, "rb") as f:
                        process_pcap_file(f.read(), "sample.pcapng")
                    st.rerun()

    st.divider()

    # 2. Gemini API Configuration
    st.subheader("🤖 Gemini AI Configuration")
    load_dotenv(override=True)
    env_key = os.environ.get("GEMINI_API_KEY", "").strip()
    
    api_key_input = st.text_input(
        "Gemini API Key",
        value=env_key,
        type="password",
        help="Enter your Google Gemini API Key. Loaded automatically from .env if present."
    )
    model_choice = st.selectbox(
        "Model",
        ["gemini-3-flash-preview", "gemini-3.1-flash-lite-preview", "gemini-3.8-flash", "gemini-3.1-pro-preview"],
        index=0
    )

    effective_key = api_key_input.strip() if api_key_input.strip() else env_key
    if effective_key:
        st.success("API Key active", icon="🔑")
    else:
        st.warning("Enter Gemini API key to enable AI Q&A", icon="⚠️")

    st.divider()

    # 3. Interactive Filters (Requirements 4)
    st.subheader("🔍 Filter HTTP Transactions")
    data = st.session_state["pcap_data"]

    filter_status_codes = []
    filter_methods = []
    filter_host = ""
    filter_uri = ""
    errors_only = False

    if data and data["transactions"]:
        all_statuses = sorted(list({t["status_code"] for t in data["transactions"] if t["status_code"] is not None}))
        all_methods = sorted(list({t["method"] for t in data["transactions"] if t["method"]}))
        all_hosts = sorted(list({t["host"] for t in data["transactions"] if t["host"]}))

        errors_only = st.checkbox("🚨 HTTP Errors Only (4xx / 5xx)", value=False)
        filter_status_codes = st.multiselect("Status Code(s)", options=all_statuses, default=[])
        filter_methods = st.multiselect("HTTP Method(s)", options=all_methods, default=[])
        filter_hosts = st.multiselect("Filter by Host", options=all_hosts, default=[])
        filter_uri = st.text_input("Search URI / Path", placeholder="e.g. /api")
    else:
        filter_hosts = []
        st.info("Upload a file to enable filters.")


# ---------------------------------------------------------
# Main Application Content
# ---------------------------------------------------------
st.title("🌐 PCAP / PCAPNG HTTP Traffic Analyzer & AI Q&A")
st.caption(
    "🔒 **Architectural Guarantee:** Raw packet capture files are strictly decoded locally using Scapy. "
    "Only structured, sanitized HTTP transaction records are provided as context to Gemini AI."
)

data = st.session_state["pcap_data"]

if not data:
    st.info("👋 Welcome! Please upload a `.pcap` or `.pcapng` file from the sidebar, or click **'Load Sample PCAP'** to explore the dashboard.")
    st.stop()

summary = data["summary"]
transactions = data["transactions"]
flows = data.get("flows", [])

tab_v1, tab_v2 = st.tabs(["🌐 HTTP Analysis", "🔀 General Flow Analysis"])

with tab_v1:

    # ---------------------------------------------------------
    # Section 1: Capture Overview & Network Metrics
    # ---------------------------------------------------------
    st.header("📊 Capture Overview & General Metrics")

    m1, m2, m3, m4, m5, m6 = st.columns(6)
    with m1:
        st.metric("Total Packets", f"{summary['total_packets']:,}")
    with m2:
        st.metric("Duration", f"{summary['duration_sec']} sec")
    with m3:
        st.metric("Start Time", summary["start_time"].split()[-1] if summary["start_time"] != "N/A" else "N/A", help=summary["start_time"])
    with m4:
        st.metric("End Time", summary["end_time"].split()[-1] if summary["end_time"] != "N/A" else "N/A", help=summary["end_time"])
    with m5:
        st.metric("HTTP Transactions", summary["total_http_transactions"])
    with m6:
        st.metric(
            "HTTP Errors (4xx/5xx)",
            summary["total_http_errors"],
            delta=f"{summary['total_http_errors']} errors" if summary["total_http_errors"] > 0 else "0",
            delta_color="inverse"
        )

    # Visual Distribution Charts
    chart_col1, chart_col2 = st.columns(2)

    with chart_col1:
        st.subheader("Protocol Distribution")
        proto_data = summary["protocol_counts"]
        if proto_data:
            proto_df = pd.DataFrame(list(proto_data.items()), columns=["Protocol", "Packets"])
            fig_proto = px.pie(
                proto_df,
                names="Protocol",
                values="Packets",
                hole=0.45,
                color_discrete_sequence=px.colors.qualitative.Safe,
                title="Protocols in Capture"
            )
            fig_proto.update_layout(margin=dict(t=30, b=10, l=10, r=10), height=300)
            st.plotly_chart(fig_proto, use_container_width=True)
        else:
            st.write("No protocol information available.")

    with chart_col2:
        st.subheader("Top IP Endpoints (Top Talkers)")
        endpoints = summary["top_endpoints"]
        if endpoints:
            ep_df = pd.DataFrame(endpoints, columns=["IP Address", "Packet Count"]).sort_values("Packet Count", ascending=True)
            fig_ep = px.bar(
                ep_df,
                x="Packet Count",
                y="IP Address",
                orientation="h",
                color="Packet Count",
                color_continuous_scale="Blues",
                title="Most Active Endpoints"
            )
            fig_ep.update_layout(margin=dict(t=30, b=10, l=10, r=10), height=300)
            st.plotly_chart(fig_ep, use_container_width=True)
        else:
            st.write("No endpoints found.")

    st.divider()

    # ---------------------------------------------------------
    # Section 2: Reassembled HTTP Transactions & Error Highlighting
    # ---------------------------------------------------------
    st.header("🔄 Reassembled HTTP Transactions")

    # Apply Sidebar Filters
    filtered_txs = transactions

    if errors_only:
        filtered_txs = [t for t in filtered_txs if t["is_error"]]

    if filter_status_codes:
        filtered_txs = [t for t in filtered_txs if t["status_code"] in filter_status_codes]

    if filter_methods:
        filtered_txs = [t for t in filtered_txs if t["method"] in filter_methods]

    if filter_hosts:
        filtered_txs = [t for t in filtered_txs if t["host"] in filter_hosts]

    if filter_uri:
        filtered_txs = [t for t in filtered_txs if filter_uri.lower() in t["uri"].lower()]

    col_tbl_info1, col_tbl_info2 = st.columns([3, 1])
    with col_tbl_info1:
        st.markdown(f"Displaying **{len(filtered_txs)}** of **{len(transactions)}** transactions.")
    with col_tbl_info2:
        if filtered_txs:
            csv_df = pd.DataFrame(filtered_txs)
            st.download_button(
                "📥 Export to CSV",
                csv_df.to_csv(index=False),
                file_name="http_transactions.csv",
                mime="text/csv",
                use_container_width=True
            )

    selected_tx_from_table = None

    if filtered_txs:
        table_rows = []
        for t in filtered_txs:
            table_rows.append({
                "ID": t["transaction_id"],
                "Method": t["method"],
                "Status Code": t["status_code"],
                "Reason": t["reason_phrase"],
                "Response Time (ms)": t["response_time_ms"],
                "Host": t["host"],
                "URI": t["uri"],
                "Client": f"{t['src_ip']}:{t['src_port']}",
                "Server": f"{t['dst_ip']}:{t['dst_port']}",
                "Req Frame #": t["req_frame_num"],
                "Resp Frame #": t.get("resp_frame_display", str(t["resp_frame_num"])),
            })
        df_display = pd.DataFrame(table_rows)

        # Apply error color highlighting
        styled_df = df_display.style.apply(style_status_codes, axis=1)

        table_selection = st.dataframe(
            styled_df,
            width="stretch",
            hide_index=True,
            on_select="rerun",
            selection_mode="single-row",
            key="http_transactions_table",
            column_config={
                "ID": st.column_config.NumberColumn(width="small"),
                "Method": st.column_config.TextColumn(width="small"),
                "Status Code": st.column_config.NumberColumn(width="small"),
                "Response Time (ms)": st.column_config.NumberColumn(format="%.1f ms"),
                "Req Frame #": st.column_config.NumberColumn(width="small"),
                "Resp Frame #": st.column_config.TextColumn(width="medium"),
            }
        )

        if table_selection and table_selection.selection and table_selection.selection.rows:
            sel_row_idx = table_selection.selection.rows[0]
            if 0 <= sel_row_idx < len(filtered_txs):
                selected_tx_from_table = filtered_txs[sel_row_idx]["transaction_id"]
    else:
        st.warning("No transactions match the selected filters.")

    st.divider()

    # ---------------------------------------------------------
    # Section 3: Deep Transaction Inspector
    # ---------------------------------------------------------
    st.header("🔎 Deep Transaction Inspector")

    if transactions:
        tx_options = {
            f"Tx #{t['transaction_id']} | {t['method']} {t['uri']} -> {t['status_code']} ({t['response_time_ms']} ms)": t
            for t in transactions
        }
        option_keys = list(tx_options.keys())

        # Sync Deep Transaction Inspector when a row is clicked in the table above
        if "inspector_selectbox" not in st.session_state or st.session_state["inspector_selectbox"] not in option_keys:
            st.session_state["inspector_selectbox"] = option_keys[0]

        if selected_tx_from_table != st.session_state.get("_last_table_selected_tx"):
            st.session_state["_last_table_selected_tx"] = selected_tx_from_table
            if selected_tx_from_table is not None:
                for idx, t in enumerate(transactions):
                    if t["transaction_id"] == selected_tx_from_table:
                        st.session_state["inspector_selectbox"] = option_keys[idx]
                        break

        selected_key = st.selectbox(
            "Select a Transaction to Inspect Full Headers & Body (or click a row in the table above):",
            option_keys,
            key="inspector_selectbox",
        )
        sel_tx = tx_options[selected_key]

        tab_overview, tab_req, tab_resp, tab_tcp = st.tabs([
            "📋 Overview", "📤 HTTP Request (Client)", "📥 HTTP Response (Server)", "🌐 TCP Stream & Timing"
        ])

        with tab_overview:
            c1, c2, c3, c4 = st.columns(4)
            c1.write(f"**Transaction ID:** #{sel_tx['transaction_id']}")
            c1.write(f"**Method:** `{sel_tx['method']}`")
            c2.write(f"**Status Code:** `{sel_tx['status_code']} {sel_tx['reason_phrase']}`")
            c2.write(f"**Host:** `{sel_tx['host']}`")
            c3.write(f"**Response Time:** `{sel_tx['response_time_ms']} ms` ({sel_tx['response_time_sec']}s)")
            c3.write(f"**Error Flag:** `{'🚨 Yes (4xx/5xx)' if sel_tx['is_error'] else '✅ No'}`")
            c4.write(f"**Request Frame:** `#{sel_tx['req_frame_num']}`")
            resp_disp = sel_tx.get('resp_frame_display', str(sel_tx['resp_frame_num']))
            c4.write(f"**Response Frame:** `#{resp_disp}`")
            st.write(f"**Full URI:** `{sel_tx['uri']}`")

        with tab_req:
            st.markdown(f"**Request Timestamp:** `{sel_tx['req_timestamp']}` (Frame `#{sel_tx['req_frame_num']}`)")
            st.write("**Request Headers:**")
            if sel_tx["req_headers"]:
                st.json(sel_tx["req_headers"])
            else:
                st.caption("No custom request headers.")

            st.write("**Request Body:**")
            if sel_tx["req_body"]:
                st.code(sel_tx["req_body"], language="json" if sel_tx["req_body"].startswith("{") else "text")
            else:
                st.caption("Empty body.")

        with tab_resp:
            resp_info = f"Frame `#{sel_tx['resp_frame_num']}`"
            if sel_tx.get('resp_start_frame') and sel_tx.get('resp_start_frame') != sel_tx.get('resp_end_frame'):
                resp_info += f" (Headers arrived in Frame `#{sel_tx['resp_start_frame']}`, completed in Frame `#{sel_tx['resp_end_frame']}` across {sel_tx.get('resp_segments_count', 1)} TCP segments)"
            st.markdown(f"**Response Timestamp:** `{sel_tx['resp_timestamp']}` ({resp_info})")
            st.write("**Response Headers:**")
            if sel_tx["resp_headers"]:
                st.json(sel_tx["resp_headers"])
            else:
                st.caption("No custom response headers.")

            st.write("**Response Body:**")
            if sel_tx["resp_body"]:
                st.code(sel_tx["resp_body"], language="json" if sel_tx["resp_body"].startswith("{") else "html" if "<html" in sel_tx["resp_body"] else "text")
            else:
                st.caption("Empty body.")

        with tab_tcp:
            st.write(f"**TCP Stream Identifier:** `{sel_tx['tcp_stream_id']}`")
            st.write(f"**Client Endpoint:** `{sel_tx['src_ip']}:{sel_tx['src_port']}`")
            st.write(f"**Server Endpoint:** `{sel_tx['dst_ip']}:{sel_tx['dst_port']}`")
            st.write(f"**Calculated Round-Trip Latency:** `{sel_tx['response_time_ms']} ms`")

    st.divider()

    # ---------------------------------------------------------
    # Section 4: AI Q&A Engine (Gemini API with RAG)
    # ---------------------------------------------------------
    st.header("💬 AI Assistant for Packet Analysis (Gemini RAG)")
    st.caption(
        "Ask any question about the network capture. The assistant answers based strictly on the extracted structured HTTP dataset, "
        "citing exact **Frame Numbers** and **Timestamps** as evidence."
    )

    # Suggested Query Chips for Easy Testing
    st.markdown("**💡 Suggested Queries (Matching Required Test Cases):**")
    c_chip1, c_chip2, c_chip3, c_chip4 = st.columns(4)

    suggested_prompt = None
    if c_chip1.button("⏱️ Slowest Request (Test 1)", use_container_width=True):
        suggested_prompt = "What was the slowest HTTP request in the capture? What was its response time, method, URI, and frame numbers?"
    if c_chip2.button("🏷️ Filter by Host (Test 2)", use_container_width=True):
        suggested_prompt = "How many requests were sent to host example.com? List their URIs, status codes, and frame numbers."
    if c_chip3.button("🔍 Find 404 Status (Test 3)", use_container_width=True):
        suggested_prompt = "Did any request return status code 404? Cite the request URI, Host, response time, and exact frame numbers."
    if c_chip4.button("🚫 Hallucination Test (Test 5)", use_container_width=True):
        suggested_prompt = "Did any client upload a sensitive file called 'credit_cards.csv' or send an SSH packet?"

    # Display Chat History
    for msg in st.session_state["chat_messages"]:
        with st.chat_message(msg["role"]):
            st.markdown(msg["content"])

    user_query = st.chat_input("Ask a question about the capture (e.g. 'Explain the error on stream payment.gateway.io')...")
    if suggested_prompt:
        user_query = suggested_prompt

    if user_query:
        # Append user question to history
        st.session_state["chat_messages"].append({"role": "user", "content": user_query})
        with st.chat_message("user"):
            st.markdown(user_query)

        # Check for API Key (from text box or from .env)
        effective_key = api_key_input.strip() if api_key_input.strip() else os.environ.get("GEMINI_API_KEY", "").strip()
        if not effective_key:
            err_msg = "⚠️ **Gemini API Key Missing:** Please provide your API key in the sidebar to run AI queries."
            st.session_state["chat_messages"].append({"role": "assistant", "content": err_msg})
            with st.chat_message("assistant"):
                st.error(err_msg)
        else:
            with st.chat_message("assistant"):
                with st.spinner("Analyzing structured dataset with Gemini..."):
                    try:
                        # 1. RAG Context Serialization (Core Requirement 3)
                        structured_rag_context = serialize_transactions_for_rag(transactions, summary)

                        # 2. Strict System Prompt (Core Requirement 3 & Hallucination Prevention)
                        system_prompt = (
                            "You are a specialized Network Protocol and Cyber Security Analysis assistant.\n"
                            "You are provided with a structured JSON dataset containing capture metrics and extracted HTTP transactions.\n\n"
                            "STRICT GROUNDING & EVIDENCE RULES:\n"
                            "1. All your statements MUST be based strictly and exclusively on the provided HTTP transactions and summary JSON block.\n"
                            "2. FRAME CITATIONS & TCP REASSEMBLY ACCURACY:\n"
                            "   - For every request, cite 'req_frame' (e.g. Frame #3247).\n"
                            "   - For every response, cite 'resp_frame' / 'resp_end_frame' (e.g. Frame #3260, which matches Wireshark's reassembled display).\n"
                            "   - Whenever a response spanned multiple TCP segments ('resp_start_frame' != 'resp_end_frame'), ALWAYS explicitly state both frames for maximum technical depth: explain that the HTTP status line/headers arrived in Frame #resp_start_frame (e.g. #3259) and the full payload completed in Frame #resp_end_frame (e.g. #3260) across the reported number of TCP segments.\n"
                            "3. NEVER fabricate or hallucinate transactions, files, hosts, IPs, or protocol events not present in the provided JSON data.\n"
                            "4. If the user asks about a file, protocol, or event that does NOT exist in the capture data (for example: SSH packets, files not requested, unknown users), you MUST explicitly state that it was not found in the capture data.\n"
                            "5. Provide crisp, technically accurate answers with markdown tables or bullet points where appropriate.\n"
                            "6. You may respond in the language used by the user (Hebrew or English)."
                        )

                        user_prompt_with_context = (
                            f"### STRUCTURED CAPTURE DATA (JSON):\n"
                            f"```json\n{structured_rag_context}\n```\n\n"
                            f"### USER QUESTION:\n{user_query}"
                        )

                        # 3. Call Modern Google GenAI SDK
                        client = genai.Client(api_key=effective_key)
                        response = client.models.generate_content(
                            model=model_choice,
                            contents=user_prompt_with_context,
                            config=types.GenerateContentConfig(
                                system_instruction=system_prompt,
                                temperature=0.1,  # Low temperature for factual precision
                            )
                        )

                        ai_text = response.text
                        st.markdown(ai_text)
                        st.session_state["chat_messages"].append({"role": "assistant", "content": ai_text})

                    except Exception as ex:
                        err_detail = f"❌ **Error generating response from Gemini API:** {ex}"
                        st.error(err_detail)
                        st.session_state["chat_messages"].append({"role": "assistant", "content": err_detail})

# ---------------------------------------------------------
# General Flow Analysis (V2) - Section 11
# ---------------------------------------------------------
with tab_v2:
    st.header("🔀 General Flow Selection & Overview")
    st.markdown(
        "**How Flows Are Identified:** TCP and UDP packets are grouped into bidirectional flows using a "
        "canonical 5-tuple `(protocol, min(endpoint_A, endpoint_B), max(endpoint_A, endpoint_B))`, "
        "which also handles loopback captures (`127.0.0.1`) cleanly via port differentiation.  \n"
        "**Client vs. Server Detection:** For TCP flows, the sender of the initial `SYN` (without `ACK`) "
        "is identified as the **Client** and the receiver as the **Server**. For UDP or mid-stream TCP "
        "captures without a `SYN`, the sender of the first observed packet is treated as the **Client**."
    )

    if not flows:
        st.warning("No TCP or UDP flows were found in this capture.")
    else:
        # Compact inline multi-select filter bar scoped exclusively to V2 General Flow Analysis
        # Options are populated dynamically from all extracted flows (empty selection = show all)
        available_protocols = sorted({f["protocol"] for f in flows if f.get("protocol")})
        available_ports = sorted({p for f in flows for p in (f["client_port"], f["server_port"])})
        available_ips = sorted({ip for f in flows for ip in (f["client_ip"], f["server_ip"])})

        f_col1, f_col2, f_col3, f_col4 = st.columns(4)
        with f_col1:
            v2_filter_protocols = st.multiselect(
                "Protocol",
                options=available_protocols,
                default=[],
                key="v2_filter_protocol",
            )
        with f_col2:
            v2_filter_ports = st.multiselect(
                "Port (Client or Server)",
                options=available_ports,
                default=[],
                key="v2_filter_ports_multi",
            )
        with f_col3:
            v2_filter_ips = st.multiselect(
                "IP Address (Client or Server)",
                options=available_ips,
                default=[],
                key="v2_filter_ips_multi",
            )
        with f_col4:
            v2_filter_min_pkts = st.number_input(
                "Min Packets",
                min_value=1,
                value=1,
                step=1,
                key="v2_filter_min_pkts",
            )

        # Apply V2 multi-select filters sequentially to produce filtered_flows
        filtered_flows = flows

        if v2_filter_protocols:
            filtered_flows = [f for f in filtered_flows if f["protocol"] in v2_filter_protocols]

        if v2_filter_ports:
            # Keep flows where either client_port or server_port is in the selected ports
            selected_ports_set = set(v2_filter_ports)
            filtered_flows = [
                f for f in filtered_flows
                if f["client_port"] in selected_ports_set or f["server_port"] in selected_ports_set
            ]

        if v2_filter_ips:
            # Keep flows where either client_ip or server_ip is in the selected IPs
            selected_ips_set = set(v2_filter_ips)
            filtered_flows = [
                f for f in filtered_flows
                if f["client_ip"] in selected_ips_set or f["server_ip"] in selected_ips_set
            ]

        if v2_filter_min_pkts > 1:
            filtered_flows = [f for f in filtered_flows if f["packet_count"] >= v2_filter_min_pkts]

        st.markdown(f"Displaying **{len(filtered_flows)}** of **{len(flows)}** bidirectional TCP/UDP flows.")

        if not filtered_flows:
            st.warning("No flows match the selected filters.")
        else:
            flow_rows = [
                {
                    "Flow ID": f["flow_id"],
                    "Protocol": f["protocol"],
                    "Client IP": f["client_ip"],
                    "Client Port": f["client_port"],
                    "Server IP": f["server_ip"],
                    "Server Port": f["server_port"],
                    "Packets": f["packet_count"],
                    "Start Time": f["start_time_str"],
                    "End Time": f["end_time_str"],
                    "Duration (s)": f["duration_sec"],
                }
                for f in filtered_flows
            ]
            flow_df = pd.DataFrame(flow_rows)

            flow_selection = st.dataframe(
                flow_df,
                width="stretch",
                hide_index=True,
                on_select="rerun",
                selection_mode="single-row",
                key="general_flows_table",
                column_config={
                    "Flow ID": st.column_config.NumberColumn(width="small"),
                    "Protocol": st.column_config.TextColumn(width="small"),
                    "Client Port": st.column_config.NumberColumn(width="small"),
                    "Server Port": st.column_config.NumberColumn(width="small"),
                    "Packets": st.column_config.NumberColumn(width="small"),
                    "Duration (s)": st.column_config.NumberColumn(format="%.4f"),
                },
            )

            selected_flow_id_from_table = None
            if flow_selection and flow_selection.selection and flow_selection.selection.rows:
                sel_flow_idx = flow_selection.selection.rows[0]
                if 0 <= sel_flow_idx < len(filtered_flows):
                    selected_flow_id_from_table = filtered_flows[sel_flow_idx]["flow_id"]

            flow_options = {
                f"Flow #{f['flow_id']} | {f['protocol']} | {f['client_ip']}:{f['client_port']} -> {f['server_ip']}:{f['server_port']} ({f['packet_count']} pkts)": f
                for f in filtered_flows
            }
            flow_option_keys = list(flow_options.keys())

            # Keep selectbox valid when filters change, and sync with table row clicks
            if "flow_selectbox" not in st.session_state or st.session_state["flow_selectbox"] not in flow_option_keys:
                st.session_state["flow_selectbox"] = flow_option_keys[0]

            if selected_flow_id_from_table != st.session_state.get("_last_flow_table_selected"):
                st.session_state["_last_flow_table_selected"] = selected_flow_id_from_table
                if selected_flow_id_from_table is not None:
                    for idx, f in enumerate(filtered_flows):
                        if f["flow_id"] == selected_flow_id_from_table:
                            st.session_state["flow_selectbox"] = flow_option_keys[idx]
                            break

            selected_flow_key = st.selectbox(
                "Select a Flow to Inspect (or click a row in the table above):",
                flow_option_keys,
                key="flow_selectbox",
            )
            sel_flow = flow_options[selected_flow_key]

            # Extract Section 12 basic flow features (first 30 packets + whole-flow aggregates)
            basic_features = extract_basic_features(sel_flow, max_packets=30)

            # 1. Unified Flow Overview & Whole-Flow Directional Aggregates Card
            with st.container(border=True):
                st.markdown(
                    f"**Flow #{sel_flow['flow_id']}** | `{sel_flow['protocol']}` | "
                    f"**Client:** `{sel_flow['client_ip']}:{sel_flow['client_port']}` ➔ "
                    f"**Server:** `{sel_flow['server_ip']}:{sel_flow['server_port']}`"
                )

                # Show only HH:MM:SS.mmm in metric cards to avoid truncation; full date+time in tooltip
                start_time_short = sel_flow["start_time_str"].split()[-1] if sel_flow["start_time_str"] != "N/A" else "N/A"
                end_time_short = sel_flow["end_time_str"].split()[-1] if sel_flow["end_time_str"] != "N/A" else "N/A"

                # Row 1: Timing & Total Volume
                r1_c1, r1_c2, r1_c3, r1_c4 = st.columns(4)
                with r1_c1:
                    st.metric("Total Packets", f"{sel_flow['packet_count']:,}")
                with r1_c2:
                    st.metric("Duration", f"{basic_features['duration_sec']:.4f} s")
                with r1_c3:
                    st.metric("Start Time", start_time_short, help=sel_flow["start_time_str"])
                with r1_c4:
                    st.metric("End Time", end_time_short, help=sel_flow["end_time_str"])

                st.divider()

                # Scope toggle: First 30 Packets Only (default) vs. Full Flow (All Packets)
                # Row 1 above always shows the full flow overview; this toggle controls Row 2 directional aggregates.
                agg_scope = st.radio(
                    "Aggregate Metrics Scope:",
                    options=["First 30 Packets Only", "Full Flow (All Packets)"],
                    index=0,
                    horizontal=True,
                    key="v2_aggregate_scope",
                )

                if agg_scope == "First 30 Packets Only":
                    disp_c2s_pkts = basic_features["first_n_c2s_packets"]
                    disp_s2c_pkts = basic_features["first_n_s2c_packets"]
                    disp_c2s_bytes = basic_features["first_n_c2s_bytes"]
                    disp_s2c_bytes = basic_features["first_n_s2c_bytes"]
                else:
                    disp_c2s_pkts = basic_features["c2s_packets"]
                    disp_s2c_pkts = basic_features["s2c_packets"]
                    disp_c2s_bytes = basic_features["c2s_bytes"]
                    disp_s2c_bytes = basic_features["s2c_bytes"]

                # Row 2: Directional Aggregates (Section 12)
                r2_c1, r2_c2, r2_c3, r2_c4 = st.columns(4)
                with r2_c1:
                    st.metric("Client → Server Packets", f"{disp_c2s_pkts:,}")
                with r2_c2:
                    st.metric("Server → Client Packets", f"{disp_s2c_pkts:,}")
                with r2_c3:
                    st.metric("Client → Server Bytes", f"{disp_c2s_bytes:,}")
                with r2_c4:
                    st.metric("Server → Client Bytes", f"{disp_s2c_bytes:,}")

                if agg_scope == "First 30 Packets Only":
                    st.caption(
                        f"First 30 packets duration: **{basic_features['first_n_duration_sec']:.4f} s** "
                        f"({basic_features['actual_packets_used']} real packets included)."
                    )

            # 2. First 30 Packets Feature Vector (Section 12)
            st.subheader("📊 Basic Flow Features — First 30 Packets")
            st.caption(
                f"**Direction Encoding:** `1` = Client → Server, `-1` = Server → Client, `0` = Zero-padded.  \n"
                f"**Missing-Packet Policy:** Fixed-length vector of 30 packets using zero-padding "
                f"(**{basic_features['actual_packets_used']}** real packets, "
                f"**{basic_features['padded_count']}** zero-padded)."
            )

            # Build 30-row DataFrame for both the table and Plotly bar chart
            direction_labels = {
                1: "Client → Server",
                -1: "Server → Client",
                0: "Zero-Padded",
            }
            seq_rows = [
                {
                    "Packet #": i + 1,
                    "Size (Bytes)": basic_features["packet_sizes"][i],
                    "Direction": basic_features["packet_directions"][i],
                    "Direction Label": direction_labels.get(basic_features["packet_directions"][i], "Zero-Padded"),
                    "IAT (sec)": basic_features["packet_iats"][i],
                    "Padded": i >= basic_features["actual_packets_used"],
                }
                for i in range(len(basic_features["packet_sizes"]))
            ]
            seq_df = pd.DataFrame(seq_rows)

            feat_col_left, feat_col_right = st.columns([1.1, 1.2])
            with feat_col_left:
                # Multi-select direction filter for the 30-packet table (empty = show all)
                dir_filter_map = {
                    "Client → Server (1)": 1,
                    "Server → Client (-1)": -1,
                    "Zero-Padded (0)": 0,
                }
                selected_dir_labels = st.multiselect(
                    "Filter by Direction:",
                    options=list(dir_filter_map.keys()),
                    default=[],
                    key="v2_seq_direction_filter",
                )

                filtered_seq_df = seq_df
                if selected_dir_labels:
                    allowed_dirs = {dir_filter_map[lbl] for lbl in selected_dir_labels}
                    filtered_seq_df = seq_df[seq_df["Direction"].isin(allowed_dirs)]

                if filtered_seq_df.empty:
                    st.info("No packets match the selected direction filter.")
                else:
                    styled_seq_df = (
                        filtered_seq_df[["Packet #", "Size (Bytes)", "Direction", "IAT (sec)", "Padded"]]
                        .style.apply(style_packet_direction, axis=1)
                    )
                    st.dataframe(
                        styled_seq_df,
                        width="stretch",
                        hide_index=True,
                        height=360,
                        column_config={
                            "Packet #": st.column_config.NumberColumn(width="small"),
                            "Size (Bytes)": st.column_config.NumberColumn(width="small"),
                            "Direction": st.column_config.NumberColumn(width="small"),
                            "IAT (sec)": st.column_config.NumberColumn(format="%.6f"),
                            "Padded": st.column_config.CheckboxColumn(width="small"),
                        },
                    )
            with feat_col_right:
                # Keep full 30-packet sequence visible on the chart using Blue / Orange / Gray palette
                fig_sizes = px.bar(
                    seq_df,
                    x="Packet #",
                    y="Size (Bytes)",
                    color="Direction Label",
                    color_discrete_map={
                        "Client → Server": "#1f77b4",
                        "Server → Client": "#ff7f0e",
                        "Zero-Padded": "#d3d3d3",
                    },
                    title="First 30 Packet Sizes by Direction",
                )
                fig_sizes.update_layout(
                    height=360,
                    margin=dict(t=40, b=20, l=10, r=10),
                    legend_title_text="Direction",
                    xaxis=dict(dtick=5),
                )
                st.plotly_chart(fig_sizes, use_container_width=True)

            # 3. Additional Custom Features (Section 13)
            st.divider()
            st.subheader("🔬 Additional Custom Features")

            # Sync Section 13 scope with the aggregate scope toggle selected above
            custom_max_packets = 30 if agg_scope == "First 30 Packets Only" else None
            custom_features = extract_custom_features(sel_flow, max_packets=custom_max_packets)

            st.caption(
                f"**Active Scope:** `{agg_scope}` "
                f"(computed over **{custom_features['packets_analyzed']}** real packets)."
            )

            # Compact 4-column summary metric card
            with st.container(border=True):
                cf_c1, cf_c2, cf_c3, cf_c4 = st.columns(4)
                with cf_c1:
                    st.metric(
                        "Byte Asymmetry",
                        f"{custom_features['byte_asymmetry']:+.4f}",
                        help=(
                            f"Profile: {custom_features['asymmetry_label']}. "
                            "Ranges from -1.0 (Server-heavy) to +1.0 (Client-heavy); 0.0 is balanced."
                        ),
                    )
                with cf_c2:
                    st.metric(
                        "Bursts (Avg Size)",
                        f"{custom_features['burst_count']} ({custom_features['avg_burst_size']:.2f} pkts)",
                        help=f"Max burst: {custom_features['max_burst_size']} packets in a single direction.",
                    )
                with cf_c3:
                    st.metric(
                        "Max Idle Gap (IAT)",
                        f"{custom_features['iat_max_gap']:.4f} s",
                        help=(
                            f"Mean IAT: {custom_features['iat_mean']:.6f} s | "
                            f"IAT Std: {custom_features['iat_std']:.6f} s"
                        ),
                    )
                with cf_c4:
                    pure_ack_display = (
                        f"{custom_features['pure_ack_ratio_pct']:.1f}%"
                        if custom_features["is_tcp"] and custom_features["pure_ack_ratio_pct"] is not None
                        else "N/A (UDP)"
                    )
                    st.metric(
                        "Pure-ACK Ratio",
                        pure_ack_display,
                        help="Share of zero-payload TCP ACK packets (no SYN/FIN/RST) out of analyzed packets.",
                    )

            # Rule-based behavioral interpretation (computed locally, no LLM/API)
            st.info(f"**Behavioral Summary:** {summarize_flow_behavior(custom_features)}")

            # Detailed breakdown: summary table (left) + TCP flags bar chart or UDP note (right)
            custom_col_left, custom_col_right = st.columns([1.45, 1.0])

            with custom_col_left:
                custom_summary_rows = [
                    {
                        "Feature": "Byte Asymmetry Ratio",
                        "Value": f"{custom_features['byte_asymmetry']:+.4f} ({custom_features['asymmetry_label']})",
                        "Interpretation": "Client vs. Server byte balance (-1 to +1)",
                    },
                    {
                        "Feature": "Burst Count",
                        "Value": str(custom_features["burst_count"]),
                        "Interpretation": "Total directional conversation turns",
                    },
                    {
                        "Feature": "Avg / Max Burst Size",
                        "Value": f"{custom_features['avg_burst_size']:.2f} / {custom_features['max_burst_size']} pkts",
                        "Interpretation": "Mean / max consecutive same-direction pkts",
                    },
                    {
                        "Feature": "Mean IAT",
                        "Value": f"{custom_features['iat_mean']:.6f} s",
                        "Interpretation": "Mean gap between consecutive packets",
                    },
                    {
                        "Feature": "IAT Std Dev",
                        "Value": f"{custom_features['iat_std']:.6f} s",
                        "Interpretation": "Timing variability (higher = bursty/idle)",
                    },
                    {
                        "Feature": "Max Idle Gap (IAT)",
                        "Value": f"{custom_features['iat_max_gap']:.6f} s",
                        "Interpretation": "Longest silent pause in the flow",
                    },
                    {
                        "Feature": "Pure-ACK Ratio",
                        "Value": pure_ack_display,
                        "Interpretation": (
                            "Share of zero-payload TCP ACK packets"
                            if custom_features["is_tcp"]
                            else "Not applicable for UDP flows"
                        ),
                    },
                ]
                custom_summary_df = pd.DataFrame(custom_summary_rows)
                st.dataframe(
                    custom_summary_df,
                    width="stretch",
                    hide_index=True,
                    column_config={
                        "Feature": st.column_config.TextColumn(width="medium"),
                        "Value": st.column_config.TextColumn(width="medium"),
                        "Interpretation": st.column_config.TextColumn(width="large"),
                    },
                )

            with custom_col_right:
                if custom_features["is_tcp"] and custom_features["tcp_flags_summary"] is not None:
                    flags_df = pd.DataFrame(
                        list(custom_features["tcp_flags_summary"].items()),
                        columns=["TCP Flag", "Packet Count"],
                    )
                    fig_flags = px.bar(
                        flags_df,
                        x="TCP Flag",
                        y="Packet Count",
                        title="TCP Control Flags & Pure-ACK Counts",
                        color_discrete_sequence=["#1f77b4"],
                    )
                    fig_flags.update_layout(
                        height=280,
                        margin=dict(t=40, b=20, l=10, r=10),
                        showlegend=False,
                    )
                    st.plotly_chart(fig_flags, use_container_width=True)
                else:
                    st.info("TCP control flag breakdown is not applicable for UDP flows.")
