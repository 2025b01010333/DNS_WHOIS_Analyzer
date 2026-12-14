import json
import re
from datetime import datetime
from pathlib import Path

from dns_lookup import get_dns_records
from whois_lookup import get_whois_info
from security_analysis import analyze_email_security
from pdf_report import generate_pdf_report


def validate_domain(domain):
    """Validate domain name format."""

    pattern = (
        r"^(?=.{1,253}$)"
        r"(?:[A-Za-z0-9]"
        r"(?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
        r"[A-Za-z]{2,63}$"
    )

    return bool(re.fullmatch(pattern, domain))


def display_section(title):
    print("\n" + "=" * 55)
    print(title)
    print("=" * 55)


def display_results(data):
    """Display collected information."""

    for key, value in data.items():
        print(f"\n{key}:")

        if value is None:
            print("  Not available")

        elif isinstance(value, list):
            for item in value:
                print("  ", item)

        elif isinstance(value, dict):
            for sub_key, sub_value in value.items():
                print(f"  {sub_key}: {sub_value}")

        else:
            print("  ", value)


def analyze_domain(domain):
    """Perform DNS, WHOIS and security analysis."""

    display_section("DNS & WHOIS INFORMATION ANALYZER")

    print(f"\nTarget Domain: {domain}")

    # 1. DNS Analysis
    display_section("[1] DNS INFORMATION")

    dns_data = get_dns_records(domain)
    display_results(dns_data)

    # 2. WHOIS Analysis
    display_section("[2] WHOIS INFORMATION")

    whois_data = get_whois_info(domain)
    display_results(whois_data)

    # 3. Email Security Analysis
    display_section("[3] EMAIL SECURITY ANALYSIS")

    security_data = analyze_email_security(domain, dns_data)
    display_results(security_data)

    # 4. Prepare complete report
    report = {
        "domain": domain,
        "analysis_date": datetime.now().isoformat(),
        "dns_information": dns_data,
        "whois_information": whois_data,
        "security_analysis": security_data
    }

    # 5. Create reports folder
    reports_folder = Path("reports")
    reports_folder.mkdir(exist_ok=True)

    # 6. Generate unique filename
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    # 7. Save JSON report
    json_filename = (
        domain.replace(".", "_")
        + "_report_"
        + timestamp
        + ".json"
    )

    json_path = reports_folder / json_filename

    with open(json_path, "w", encoding="utf-8") as file:
        json.dump(report, file, indent=4, default=str)

    print(f"\nJSON report saved at: {json_path}")

    # 8. Generate PDF report
    pdf_filename = (
        domain.replace(".", "_")
        + "_security_report_"
        + timestamp
        + ".pdf"
    )

    pdf_path = reports_folder / pdf_filename

    generate_pdf_report(report, pdf_path)

    print(f"PDF report saved at: {pdf_path}")

    # 9. Completion message
    display_section("ANALYSIS COMPLETED SUCCESSFULLY")

    print(f"\nDomain analyzed: {domain}")
    print("DNS collection: Completed")
    print("WHOIS collection: Completed")
    print("Security analysis: Completed")
    print("JSON report: Generated")
    print("PDF report: Generated")


# Main Program
if __name__ == "__main__":

    display_section("WELCOME TO DNS & WHOIS ANALYZER")

    domain = input("\nEnter domain name to analyze: ").strip()

    if not domain:
        print("\nError: Domain name cannot be empty.")

    elif not validate_domain(domain):
        print("\nInvalid domain name!")
        print("Example: google.com")

    else:
        try:
            analyze_domain(domain)

        except KeyboardInterrupt:
            print("\nAnalysis cancelled by user.")

        except Exception as error:
            print(f"\nAn unexpected error occurred: {error}")