import dns.resolver


def get_dns_records(domain):
    """Collect DNS records for a given domain."""

    resolver = dns.resolver.Resolver()
    resolver.timeout = 3
    resolver.lifetime = 8

    record_types = ["A", "AAAA", "MX", "NS", "TXT"]
    results = {}

    for record_type in record_types:
        try:
            answers = resolver.resolve(domain, record_type)

            records = []

            for answer in answers:
                if record_type == "MX":
                    records.append({
                        "priority": answer.preference,
                        "mail_server": str(answer.exchange)
                    })

                elif record_type == "TXT":
                    value = b"".join(answer.strings).decode(
                        "utf-8", errors="replace"
                    )
                    records.append(value)

                else:
                    records.append(str(answer))

            results[record_type] = records

        except dns.resolver.NoAnswer:
            results[record_type] = ["No records found"]

        except dns.resolver.NXDOMAIN:
            results[record_type] = ["Domain does not exist"]
            break

        except dns.resolver.NoNameservers:
            results[record_type] = ["No nameservers available"]

        except dns.exception.Timeout:
            results[record_type] = ["DNS request timed out"]

        except Exception as error:
            results[record_type] = [f"Error: {error}"]

    return results


if __name__ == "__main__":
    domain = input("Enter domain name: ").strip()

    if not domain:
        print("Please enter a valid domain name.")
    else:
        print(f"\nDNS Information for: {domain}")
        print("-" * 45)

        dns_data = get_dns_records(domain)

        for record_type, records in dns_data.items():
            print(f"\n{record_type} Records:")

            for record in records:
                print("  ", record)