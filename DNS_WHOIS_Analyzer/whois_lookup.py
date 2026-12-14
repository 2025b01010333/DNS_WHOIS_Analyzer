import whois


def get_whois_info(domain):
    """Collect domain registration information."""

    try:
        data = whois.whois(domain)

        if not data or not data.domain_name:
            return {"error": "WHOIS information not found."}

        results = {
            "Domain Name": data.domain_name,
            "Registrar": data.registrar,
            "Creation Date": data.creation_date,
            "Expiration Date": data.expiration_date,
            "Updated Date": data.updated_date,
            "Domain Status": data.status,
            "Name Servers": data.name_servers,
            "Registrant": data.name,
            "Organization": data.org,
            "Country": data.country
        }

        return results

    except Exception as error:
        return {"error": str(error)}


def display_whois_info(domain):
    """Display WHOIS information."""

    print(f"\nWHOIS Information for: {domain}")
    print("=" * 50)

    results = get_whois_info(domain)

    for key, value in results.items():
        print(f"\n{key}:")

        if value is None:
            print("  Not available")

        elif isinstance(value, list):
            for item in value:
                print(" ", item)

        else:
            print(" ", value)


if __name__ == "__main__":
    domain = input("Enter domain name: ").strip()

    if domain:
        display_whois_info(domain)
    else:
        print("Please enter a valid domain name.")