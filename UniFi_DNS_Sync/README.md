# UniFi DNS Sync

Console app for scheduled synchronization of UniFi client hostnames to Technitium DNS A records.

## Configuration

Copy `appsettings.example.json` to `appsettings.json` next to the executable and fill in:

- `UniFi.UserName` / `UniFi.Password`: local UniFi OS user credentials
- `Technitium.ApiToken`: Technitium DNS Server API token
- `Sync.ZoneMappings`: mapping from IPv4 ranges to Technitium zones
- `Sync.RecordExpirySeconds`: automatic cleanup timeout for records that are no longer refreshed

Secrets can also be supplied as environment variables:

- `UNIFI_USERNAME`
- `UNIFI_PASSWORD`
- `TECHNITIUM_API_TOKEN`

Example for multiple zones:

```json
"Sync": {
  "TtlSeconds": 300,
  "RecordExpirySeconds": 900,
  "ZoneMappings": [
    {
      "Cidr": "192.168.10.0/24",
      "ZoneName": "lan.home.arpa"
    },
    {
      "Cidr": "192.168.20.0/24",
      "ZoneName": "iot.home.arpa"
    }
  ]
}
```

`Cidr` is preferred. `Ipv4Prefix` also works for simple ranges such as `192.168.30.`.
Set `RecordExpirySeconds` higher than the Task Scheduler interval, for example 900 seconds when the task runs every 5 minutes. Set it to `null` to disable automatic expiry.

## Run

```powershell
dotnet run -- --config appsettings.json
```

For Task Scheduler, publish the app and run the generated executable every few minutes:

```powershell
dotnet publish -c Release -r win-x64 --self-contained false
```

The program overwrites existing A records for the same host with the current IPv4 address. Records are written with Technitium's `expiryTtl`, so a record disappears automatically when it is no longer refreshed by later runs.
