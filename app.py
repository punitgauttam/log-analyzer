import streamlit as st
from log_analyzer import pre_filter_logs, analyze_logs

st.title("AI-Assisted Log Analysis Tool")

st.markdown("Upload a log file or paste log text to analyze errors, warnings, patterns, root causes, and get remediation steps.")

# Initialize session state for log_text
if 'log_text' not in st.session_state:
    st.session_state.log_text = None

# Create tabs for two input methods
tab1, tab2 = st.tabs(["Upload File", "Paste Text"])

# Tab 1: File Upload
with tab1:
    st.subheader("Upload a Log File")
    uploaded_file = st.file_uploader("Choose a log file", type=['txt', 'log'])
    
    if uploaded_file is not None:
        st.session_state.log_text = uploaded_file.read().decode('utf-8')
        st.subheader("Log Preview")
        st.text_area("First 1000 characters", st.session_state.log_text[:1000], height=200, disabled=True)

# Tab 2: Text Input
with tab2:
    st.subheader("Paste Log Text")
    pasted_text = st.text_area("Paste your log content here:", height=300, placeholder="Paste log text here...")
    
    if pasted_text:
        st.session_state.log_text = pasted_text
        st.info(f"📊 Log size: {len(pasted_text)} characters, {len(pasted_text.split(chr(10)))} lines")

# Analyze button - placed outside tabs so it's always visible
st.divider()

if st.session_state.log_text:
    if st.button("🔍 Analyze Logs", type="primary", use_container_width=True):
        with st.spinner("Filtering logs..."):
            filtered = pre_filter_logs(st.session_state.log_text)
        
        if filtered.strip():
            st.subheader("Filtered Errors and Warnings")
            st.text_area("Filtered Logs", filtered, height=200, disabled=True)
            
            with st.spinner("Analyzing logs..."):
                result = analyze_logs(filtered)
            
            st.subheader("Incident Summary Report")
            st.markdown(result)
            
            # Download option
            st.download_button(
                label="📥 Download Report as Text",
                data=result,
                file_name="incident_report.txt",
                mime="text/plain",
                use_container_width=True
            )
        else:
            st.info("No errors or warnings found in the logs.")
else:
    st.info("👆 Upload a log file or paste log text to begin analysis")