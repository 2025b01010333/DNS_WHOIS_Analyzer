import streamlit as st
import json
from pathlib import Path
from datetime import datetime

from dns_lookup import get_dns_records
from whois_lookup import get_whois_info
from security_analysis import analyze_email_security
from pdf_report import generate_pdf_report


# Page configuration
st.set_page_config(
    page_title="DNS & WHOIS Analyzer",
    page_icon="🔐",
    layout="wide"
)


# Custom styling
st.markdown("""
<style>
.main {
    background-color: #0b1120;
}
.block-container {
    padding-top: 2rem;
}
[data-testid="stMetric"] {
    background: #17243a;
    padding: 18px;
    border-radius: 12px;
    border: 1px solid #263b59;
}
.stButton > button {
    background-color: #1677ff;
    color: white;
    border-radius: 8px;
    border: none;
    height: 45px;
    font-weight: bold;
}
</style>
""", unsafe_allow_html=True)


# Domain validation
def validate_domain(domain):
    import re

    pattern = (
        r"^(?=.{1,253}$)"
        r"(?:[A-Za-z0-9]"
        r"(?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
        r"[A-Za-z]{2,63}$"
    )

    return bool(re.fullmatch(pattern, domain))


# Dashboard heading
st.title("🔐 DNS & WHOIS Analyzer")

st.markdown(
    "### Cybersecurity Domain Intelligence Dashboard"
)

st.write(
    "Analyze domain DNS records, registration information "
    "and email security configurations."
)

st.divider()


# Domain input
st.subheader("🌐 Domain Analysis")

col1, col2 = st.columns([4, 1])

with col1:
    domain = st.text_input(
        "Enter domain name",
        placeholder="Example: google.com"
    )

with col2:
    st.write("")
    st.write("")
    analyze_button = st.button(
        "Analyze Domain",
        use_container_width=True
    )


# Analysis
if analyze_button:

    if not domain.strip():
        st.error("Please enter a domain name.")

    elif not validate_domain(domain.strip()):
        st.error("Invalid domain name. Example: google.com")

    else:
        domain = domain.strip()

        with st.spinner("Collecting DNS, WHOIS and security information..."):

            try:
                dns_data = get_dns_records(domain)

                whois_data = get_whois_info(domain)

                security_data = analyze_email_security(
                    domain,
                    dns_data
                )

                report = {
                    "domain": domain,
                    "analysis_date": datetime.now().isoformat(),
                    "dns_information": dns_data,
                    "whois_information": whois_data,
                    "security_analysis": security_data
                }

                reports_folder = Path("reports")
                reports_folder.mkdir(exist_ok=True)

                timestamp = datetime.now().strftime(
                    "%Y%m%d_%H%M%S"
                )

                json_path = (
                    reports_folder /
                    f"{domain.replace('.', '_')}_report_{timestamp}.json"
                )

                pdf_path = (
                    reports_folder /
                    f"{domain.replace('.', '_')}_security_report_{timestamp}.pdf"
                )

                with open(
                    json_path,
                    "w",
                    encoding="utf-8"
                ) as file:
                    json.dump(
                        report,
                        file,
                        indent=4,
                        default=str
                    )

                generate_pdf_report(report, pdf_path)

                st.session_state["analysis_report"] = report
                st.session_state["json_path"] = str(json_path)
                st.session_state["pdf_path"] = str(pdf_path)

                st.success("Domain analysis completed successfully!")

            except Exception as error:
                st.error(f"Analysis failed: {error}")


# Display results
if "analysis_report" in st.session_state:

    report = st.session_state["analysis_report"]

    dns_data = report["dns_information"]
    whois_data = report["whois_information"]
    security_data = report["security_analysis"]

    st.divider()

    st.header("📊 Analysis Dashboard")

    st.write(f"**Target Domain:** {report['domain']}")

    # Summary metrics
    col1, col2, col3 = st.columns(3)

    with col1:
        st.metric(
            "DNS Record Types",
            len(dns_data)
        )

    with col2:
        st.metric(
            "WHOIS Fields",
            len(whois_data)
        )

    with col3:
        present_checks = sum(
            1 for item in security_data.values()
            if item.get("status") == "Present"
        )

        st.metric(
            "Security Records Present",
            f"{present_checks}/2"
        )

    st.divider()

    # Tabs
    tab1, tab2, tab3, tab4 = st.tabs([
        "🌐 DNS Records",
        "📋 WHOIS Details",
        "🛡️ Security Analysis",
        "📄 Reports"
    ])

    with tab1:
        st.subheader("DNS Information")

        for record_type, records in dns_data.items():

            with st.expander(
                f"{record_type} Records",
                expanded=True
            ):
                for record in records:
                    st.write(record)

    with tab2:
        st.subheader("WHOIS Information")

        for key, value in whois_data.items():
            st.write(f"**{key}:**")

            if isinstance(value, list):
                for item in value:
                    st.write(f"- {item}")
            else:
                st.write(value if value is not None else "Not available")

    with tab3:
        st.subheader("Email Security Findings")

        for name, details in security_data.items():

            status = details.get("status", "Unknown")

            if status == "Present":
                st.success(f"{name}: {status}")
            elif status == "Not found":
                st.warning(f"{name}: {status}")
            else:
                st.info(f"{name}: {status}")

            st.write(
                details.get(
                    "observation",
                    "No additional observation."
                )
            )

            for record in details.get("records", []):
                st.code(record)

            st.divider()

    with tab4:
        st.subheader("Download Analysis Reports")

        json_path = Path(st.session_state["json_path"])
        pdf_path = Path(st.session_state["pdf_path"])

        if json_path.exists():
            st.download_button(
                "⬇️ Download JSON Report",
                data=json_path.read_bytes(),
                file_name=json_path.name,
                mime="application/json"
            )

        if pdf_path.exists():
            st.download_button(
                "⬇️ Download PDF Report",
                data=pdf_path.read_bytes(),
                file_name=pdf_path.name,
                mime="application/pdf"
            )


# Footer
st.divider()

st.caption(
    "DNS & WHOIS Analyzer | Cybersecurity Academic Project"
)