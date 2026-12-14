import dns.resolver


def analyze_email_security(domain, dns_data):
    """Check basic SPF and DMARC configurations."""

    results = {}

    # Check SPF
    txt_records = dns_data.get("TXT", [])

    spf_records = [
        record for record in txt_records
        if isinstance(record, str)
        and record.lower().startswith("v=spf1")
    ]

    if spf_records:
        results["SPF"] = {
            "status": "Present",
            "records": spf_records
        }

        if any("~all" in record for record in spf_records):
            results["SPF"]["observation"] = "Soft-fail policy detected."
        elif any("-all" in record for record in spf_records):
            results["SPF"]["observation"] = "Hard-fail policy detected."
        else:
            results["SPF"]["observation"] = (
                "Review the SPF ending policy."
            )

    else:
        results["SPF"] = {
            "status": "Not found",
            "observation": "No SPF record was detected."
        }

    # Check DMARC
    dmarc_domain = f"_dmarc.{domain}"

    try:
        answers = dns.resolver.resolve(dmarc_domain, "TXT")

        dmarc_records = [
            b"".join(answer.strings).decode(
                "utf-8", errors="replace"
            )
            for answer in answers
        ]

        valid_records = [
            record for record in dmarc_records
            if record.lower().startswith("v=dmarc1")
        ]

        if valid_records:
            results["DMARC"] = {
                "status": "Present",
                "records": valid_records
            }

            results["DMARC"]["observation"] = (
                "DMARC policy: "
                + ", ".join(
                    [
                        part.strip()
                        for part in valid_records[0].split(";")
                        if part.strip().lower().startswith("p=")
                    ]
                )
            )

        else:
            results["DMARC"] = {
                "status": "Not found",
                "observation": "No valid DMARC record detected."
            }

    except dns.resolver.NXDOMAIN:
        results["DMARC"] = {
            "status": "Not found",
            "observation": "DMARC record does not exist."
        }

    except dns.resolver.NoAnswer:
        results["DMARC"] = {
            "status": "Not found",
            "observation": "No DMARC TXT answer found."
        }

    except dns.exception.Timeout:
        results["DMARC"] = {
            "status": "Unknown",
            "observation": "DNS request timed out."
        }

    except Exception as error:
        results["DMARC"] = {
            "status": "Unknown",
            "observation": str(error)
        }

    return results