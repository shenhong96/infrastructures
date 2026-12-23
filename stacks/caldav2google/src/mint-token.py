#!/usr/bin/env python3

from google_auth_oauthlib.flow import InstalledAppFlow

# Must match caldav2google's scope exactly.
SCOPES = ["https://www.googleapis.com/auth/calendar"]


def main() -> None:
    flow = InstalledAppFlow.from_client_secrets_file("credentials.json", SCOPES)
    creds = flow.run_local_server(port=0)
    with open("token.json", "w", encoding="utf-8") as f:
        f.write(creds.to_json())
    print("Wrote token.json — copy it into the stack's data/ directory on CT111.")


if __name__ == "__main__":
    main()
