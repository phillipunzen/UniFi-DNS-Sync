using System.Globalization;
using System.Net;
using System.Net.Http.Json;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

var result = await UniFiDnsSyncApp.RunAsync(args);
return result;

internal static partial class UniFiDnsSyncApp
{
    internal static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        ReadCommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
    };

    public static async Task<int> RunAsync(string[] args)
    {
        try
        {
            var configPath = GetConfigPath(args);
            var config = await AppConfig.LoadAsync(configPath);
            config.ApplyEnvironmentOverrides();
            config.Validate();

            using var unifiClient = CreateHttpClient(config.UniFi.AllowInvalidCertificate);
            using var technitiumClient = CreateHttpClient(config.Technitium.AllowInvalidCertificate);

            var unifi = new UniFiClient(unifiClient, config.UniFi);
            var technitium = new TechnitiumClient(technitiumClient, config.Technitium);
            var sync = new DnsSynchronizer(unifi, technitium, config.Sync);

            var summary = await sync.RunAsync();
            Console.WriteLine(
                FormattableString.Invariant(
                    $"Done. UniFi clients: {summary.TotalClients}, valid hosts: {summary.ValidHosts}, updated records: {summary.UpdatedRecords}, skipped: {summary.SkippedClients}."));

            return 0;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"Sync failed: {ex.Message}");
            if (ex is not ConfigurationException)
            {
                Console.Error.WriteLine(ex);
            }

            return 1;
        }
    }

    private static string GetConfigPath(string[] args)
    {
        var index = Array.FindIndex(args, a => string.Equals(a, "--config", StringComparison.OrdinalIgnoreCase));
        if (index >= 0 && args.Length > index + 1)
        {
            return args[index + 1];
        }

        return Path.Combine(AppContext.BaseDirectory, "appsettings.json");
    }

    private static HttpClient CreateHttpClient(bool allowInvalidCertificate)
    {
        var handler = new HttpClientHandler
        {
            CookieContainer = new CookieContainer(),
            UseCookies = true,
            AutomaticDecompression = DecompressionMethods.All
        };

        if (allowInvalidCertificate)
        {
            handler.ServerCertificateCustomValidationCallback = AcceptCertificateForPrivateDnsServers;
        }

        return new HttpClient(handler)
        {
            Timeout = TimeSpan.FromSeconds(30)
        };
    }

    private static bool AcceptCertificateForPrivateDnsServers(
        HttpRequestMessage _,
        X509Certificate2? __,
        X509Chain? ___,
        SslPolicyErrors ____)
    {
        return true;
    }
}

internal sealed class DnsSynchronizer(UniFiClient unifi, TechnitiumClient technitium, SyncOptions options)
{
    public async Task<SyncSummary> RunAsync(CancellationToken cancellationToken = default)
    {
        var clients = await unifi.GetClientsAsync(cancellationToken);
        var hosts = BuildHosts(clients).ToList();
        var updatedRecords = 0;

        foreach (var host in hosts)
        {
            await technitium.UpsertARecordAsync(
                host.ZoneName,
                host.Fqdn,
                host.IpAddress,
                options.TtlSeconds,
                options.RecordExpirySeconds,
                cancellationToken);
            updatedRecords++;
            Console.WriteLine($"A {host.Fqdn} -> {host.IpAddress}");
        }

        return new SyncSummary(clients.Count, hosts.Count, updatedRecords, clients.Count - hosts.Count);
    }

    private IEnumerable<DnsHost> BuildHosts(IEnumerable<UniFiClientDevice> clients)
    {
        var seenRecords = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var client in clients)
        {
            if (string.IsNullOrWhiteSpace(client.IpAddress) || !IPAddress.TryParse(client.IpAddress, out var ip))
            {
                continue;
            }

            if (ip.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork)
            {
                continue;
            }

            var zoneName = options.ResolveZone(ip, client.IpAddress);
            if (zoneName is null)
            {
                continue;
            }

            var name = HostNameNormalizer.Normalize(client.HostName);
            if (string.IsNullOrWhiteSpace(name))
            {
                name = HostNameNormalizer.Normalize(client.Name);
            }

            if (string.IsNullOrWhiteSpace(name))
            {
                continue;
            }

            if (!string.IsNullOrWhiteSpace(options.HostNameSuffixToTrim)
                && name.EndsWith(options.HostNameSuffixToTrim, StringComparison.OrdinalIgnoreCase))
            {
                name = name[..^options.HostNameSuffixToTrim.Length].TrimEnd('.');
            }

            var fqdn = $"{name}.{zoneName.Trim('.')}";
            if (!seenRecords.Add(fqdn))
            {
                Console.WriteLine($"Skipping duplicate DNS record '{fqdn}' with IP {client.IpAddress}.");
                continue;
            }

            yield return new DnsHost(name, fqdn, client.IpAddress, zoneName);
        }
    }
}

internal sealed class UniFiClient(HttpClient httpClient, UniFiOptions options)
{
    public async Task<IReadOnlyList<UniFiClientDevice>> GetClientsAsync(CancellationToken cancellationToken)
    {
        await LoginAsync(cancellationToken);

        foreach (var path in GetClientPaths())
        {
            var clients = await TryReadClientsAsync(path, cancellationToken);
            if (clients.Count > 0)
            {
                Console.WriteLine($"Loaded {clients.Count} UniFi clients from {path}.");
                return clients;
            }
        }

        throw new InvalidOperationException("No UniFi clients were returned by the configured API endpoints.");
    }

    private async Task LoginAsync(CancellationToken cancellationToken)
    {
        var loginUri = new Uri(options.BaseUrl, "/api/auth/login");
        using var response = await httpClient.PostAsJsonAsync(
            loginUri,
            new { username = options.UserName, password = options.Password, remember = false },
            UniFiDnsSyncApp.JsonOptions,
            cancellationToken);

        if (!response.IsSuccessStatusCode)
        {
            var body = await response.Content.ReadAsStringAsync(cancellationToken);
            throw new InvalidOperationException($"UniFi login failed with HTTP {(int)response.StatusCode}: {body}");
        }

        if (response.Headers.TryGetValues("x-csrf-token", out var values))
        {
            httpClient.DefaultRequestHeaders.Remove("x-csrf-token");
            httpClient.DefaultRequestHeaders.Add("x-csrf-token", values.First());
        }
    }

    private IEnumerable<string> GetClientPaths()
    {
        if (options.ClientEndpointPaths.Count > 0)
        {
            foreach (var path in options.ClientEndpointPaths)
            {
                yield return path.Replace("{site}", options.Site, StringComparison.OrdinalIgnoreCase);
            }

            yield break;
        }

        yield return $"/proxy/network/api/s/{options.Site}/stat/sta";
        yield return $"/proxy/network/api/s/{options.Site}/rest/user";
    }

    private async Task<IReadOnlyList<UniFiClientDevice>> TryReadClientsAsync(
        string path,
        CancellationToken cancellationToken)
    {
        var uri = new Uri(options.BaseUrl, path);

        try
        {
            using var response = await httpClient.GetAsync(uri, cancellationToken);
            var body = await response.Content.ReadAsStringAsync(cancellationToken);
            if (!response.IsSuccessStatusCode)
            {
                Console.WriteLine($"UniFi endpoint {path} returned HTTP {(int)response.StatusCode}.");
                return [];
            }

            using var document = JsonDocument.Parse(body);
            var data = ExtractDataArray(document.RootElement);
            if (data.ValueKind != JsonValueKind.Array)
            {
                Console.WriteLine($"UniFi endpoint {path} did not return a data array.");
                return [];
            }

            return data.EnumerateArray()
                .Select(ParseClient)
                .Where(static c => c is not null)
                .Cast<UniFiClientDevice>()
                .ToList();
        }
        catch (Exception ex) when (ex is HttpRequestException or JsonException or TaskCanceledException)
        {
            Console.WriteLine($"UniFi endpoint {path} failed: {ex.Message}");
            return [];
        }
    }

    private static JsonElement ExtractDataArray(JsonElement root)
    {
        if (root.ValueKind == JsonValueKind.Array)
        {
            return root;
        }

        if (root.ValueKind == JsonValueKind.Object && root.TryGetProperty("data", out var data))
        {
            return data;
        }

        return default;
    }

    private static UniFiClientDevice? ParseClient(JsonElement item)
    {
        var ip = ReadString(item, "ip", "last_ip", "fixed_ip", "network_ip");
        var hostName = ReadString(item, "hostname", "host_name", "dhcp_hostname", "name");
        var name = ReadString(item, "name", "display_name");

        return string.IsNullOrWhiteSpace(ip)
            ? null
            : new UniFiClientDevice(hostName, name, ip);
    }

    private static string? ReadString(JsonElement item, params string[] propertyNames)
    {
        foreach (var propertyName in propertyNames)
        {
            if (!item.TryGetProperty(propertyName, out var value))
            {
                continue;
            }

            if (value.ValueKind == JsonValueKind.String)
            {
                return value.GetString();
            }

            if (value.ValueKind == JsonValueKind.Number)
            {
                return value.GetRawText();
            }
        }

        return null;
    }
}

internal sealed class TechnitiumClient(HttpClient httpClient, TechnitiumOptions options)
{
    public async Task UpsertARecordAsync(
        string zoneName,
        string fqdn,
        string ipAddress,
        int ttlSeconds,
        int? recordExpirySeconds,
        CancellationToken cancellationToken)
    {
        var query = new Dictionary<string, string?>
        {
            ["token"] = options.ApiToken,
            ["zone"] = zoneName,
            ["domain"] = fqdn,
            ["type"] = "A",
            ["ipAddress"] = ipAddress,
            ["ttl"] = ttlSeconds.ToString(CultureInfo.InvariantCulture),
            ["overwrite"] = "true",
            ["comments"] = "Managed by UniFi_DNS_Sync"
        };

        if (recordExpirySeconds is > 0)
        {
            query["expiryTtl"] = recordExpirySeconds.Value.ToString(CultureInfo.InvariantCulture);
        }

        var uri = new UriBuilder(new Uri(options.BaseUrl, "/api/zones/records/add"))
        {
            Query = string.Join("&", query.Select(kvp =>
                $"{Uri.EscapeDataString(kvp.Key)}={Uri.EscapeDataString(kvp.Value ?? string.Empty)}"))
        }.Uri;

        using var response = await httpClient.GetAsync(uri, cancellationToken);
        var body = await response.Content.ReadAsStringAsync(cancellationToken);

        if (!response.IsSuccessStatusCode)
        {
            throw new InvalidOperationException($"Technitium record update failed with HTTP {(int)response.StatusCode}: {body}");
        }

        using var document = JsonDocument.Parse(body);
        if (document.RootElement.TryGetProperty("status", out var status)
            && string.Equals(status.GetString(), "error", StringComparison.OrdinalIgnoreCase))
        {
            var message = document.RootElement.TryGetProperty("errorMessage", out var error)
                ? error.GetString()
                : body;
            throw new InvalidOperationException($"Technitium record update failed: {message}");
        }
    }
}

internal static partial class HostNameNormalizer
{
    public static string? Normalize(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        var name = value.Trim().Trim('.').ToLowerInvariant();
        name = WhiteSpaceRegex().Replace(name, "-");
        name = InvalidHostCharacterRegex().Replace(name, "-");
        name = RepeatedDashRegex().Replace(name, "-").Trim('-');

        if (string.IsNullOrWhiteSpace(name))
        {
            return null;
        }

        var labels = name.Split('.', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (labels.Any(label => label.Length is < 1 or > 63))
        {
            return null;
        }

        return string.Join('.', labels);
    }

    [GeneratedRegex(@"\s+")]
    private static partial Regex WhiteSpaceRegex();

    [GeneratedRegex(@"[^a-z0-9.-]")]
    private static partial Regex InvalidHostCharacterRegex();

    [GeneratedRegex(@"-+")]
    private static partial Regex RepeatedDashRegex();
}

internal sealed class AppConfig
{
    public UniFiOptions UniFi { get; init; } = new();
    public TechnitiumOptions Technitium { get; init; } = new();
    public SyncOptions Sync { get; init; } = new();

    public static async Task<AppConfig> LoadAsync(string path)
    {
        if (!File.Exists(path))
        {
            throw new ConfigurationException($"Config file not found: {path}");
        }

        await using var stream = File.OpenRead(path);
        return await JsonSerializer.DeserializeAsync<AppConfig>(stream, UniFiDnsSyncApp.JsonOptions)
            ?? throw new ConfigurationException($"Config file is empty: {path}");
    }

    public void ApplyEnvironmentOverrides()
    {
        UniFi.UserName = Environment.GetEnvironmentVariable("UNIFI_USERNAME") ?? UniFi.UserName;
        UniFi.Password = Environment.GetEnvironmentVariable("UNIFI_PASSWORD") ?? UniFi.Password;
        Technitium.ApiToken = Environment.GetEnvironmentVariable("TECHNITIUM_API_TOKEN") ?? Technitium.ApiToken;
    }

    public void Validate()
    {
        UniFi.Validate();
        Technitium.Validate();
        Sync.Validate();
    }
}

internal sealed class UniFiOptions
{
    public Uri BaseUrl { get; init; } = new("https://192.168.10.1");
    public string Site { get; init; } = "default";
    public string UserName { get; set; } = "";
    public string Password { get; set; } = "";
    public bool AllowInvalidCertificate { get; init; } = true;
    public List<string> ClientEndpointPaths { get; init; } = [];

    public void Validate()
    {
        if (string.IsNullOrWhiteSpace(UserName))
        {
            throw new ConfigurationException("UniFi.UserName or UNIFI_USERNAME is required.");
        }

        if (string.IsNullOrWhiteSpace(Password))
        {
            throw new ConfigurationException("UniFi.Password or UNIFI_PASSWORD is required.");
        }

        if (string.IsNullOrWhiteSpace(Site))
        {
            throw new ConfigurationException("UniFi.Site is required.");
        }
    }
}

internal sealed class TechnitiumOptions
{
    public Uri BaseUrl { get; init; } = new("http://192.168.10.21:5380");
    public string ApiToken { get; set; } = "";
    public bool AllowInvalidCertificate { get; init; }

    public void Validate()
    {
        if (string.IsNullOrWhiteSpace(ApiToken))
        {
            throw new ConfigurationException("Technitium.ApiToken or TECHNITIUM_API_TOKEN is required.");
        }
    }
}

internal sealed class SyncOptions
{
    public string? ZoneName { get; init; }
    public int TtlSeconds { get; init; } = 300;
    public int? RecordExpirySeconds { get; init; } = 900;
    public string? RequiredIpv4Prefix { get; init; }
    public string? HostNameSuffixToTrim { get; init; }
    public List<Ipv4ZoneMapping> ZoneMappings { get; init; } = [];

    public void Validate()
    {
        if (ZoneMappings.Count == 0 && string.IsNullOrWhiteSpace(ZoneName))
        {
            throw new ConfigurationException("At least one Sync.ZoneMappings entry or legacy Sync.ZoneName is required.");
        }

        if (TtlSeconds <= 0)
        {
            throw new ConfigurationException("Sync.TtlSeconds must be greater than 0.");
        }

        if (RecordExpirySeconds is <= 0)
        {
            throw new ConfigurationException("Sync.RecordExpirySeconds must be null or greater than 0.");
        }

        if (RecordExpirySeconds is not null && RecordExpirySeconds <= TtlSeconds)
        {
            throw new ConfigurationException("Sync.RecordExpirySeconds should be greater than Sync.TtlSeconds.");
        }

        foreach (var mapping in ZoneMappings)
        {
            mapping.Validate();
        }
    }

    public string? ResolveZone(IPAddress ipAddress, string ipAddressText)
    {
        foreach (var mapping in ZoneMappings)
        {
            if (mapping.Matches(ipAddress, ipAddressText))
            {
                return mapping.ZoneName;
            }
        }

        if (!string.IsNullOrWhiteSpace(ZoneName)
            && (string.IsNullOrWhiteSpace(RequiredIpv4Prefix)
                || ipAddressText.StartsWith(RequiredIpv4Prefix, StringComparison.Ordinal)))
        {
            return ZoneName;
        }

        return null;
    }
}

internal sealed class Ipv4ZoneMapping
{
    public string ZoneName { get; init; } = "";
    public string? Cidr { get; init; }
    public string? Ipv4Prefix { get; init; }

    public void Validate()
    {
        if (string.IsNullOrWhiteSpace(ZoneName))
        {
            throw new ConfigurationException("Sync.ZoneMappings entries require ZoneName.");
        }

        if (string.IsNullOrWhiteSpace(Cidr) && string.IsNullOrWhiteSpace(Ipv4Prefix))
        {
            throw new ConfigurationException($"Sync.ZoneMappings entry for zone '{ZoneName}' requires Cidr or Ipv4Prefix.");
        }

        if (!string.IsNullOrWhiteSpace(Cidr))
        {
            _ = ParseCidr(Cidr);
        }
    }

    public bool Matches(IPAddress ipAddress, string ipAddressText)
    {
        if (!string.IsNullOrWhiteSpace(Cidr))
        {
            var (network, prefixLength) = ParseCidr(Cidr);
            return IsInCidr(ipAddress, network, prefixLength);
        }

        return !string.IsNullOrWhiteSpace(Ipv4Prefix)
            && ipAddressText.StartsWith(Ipv4Prefix, StringComparison.Ordinal);
    }

    private static (IPAddress Network, int PrefixLength) ParseCidr(string cidr)
    {
        var parts = cidr.Split('/', StringSplitOptions.TrimEntries);
        if (parts.Length != 2
            || !IPAddress.TryParse(parts[0], out var network)
            || network.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork
            || !int.TryParse(parts[1], CultureInfo.InvariantCulture, out var prefixLength)
            || prefixLength is < 0 or > 32)
        {
            throw new ConfigurationException($"Invalid IPv4 CIDR mapping: {cidr}");
        }

        return (network, prefixLength);
    }

    private static bool IsInCidr(IPAddress ipAddress, IPAddress network, int prefixLength)
    {
        var ip = ToUInt32(ipAddress);
        var networkValue = ToUInt32(network);
        var mask = prefixLength == 0 ? 0u : uint.MaxValue << (32 - prefixLength);
        return (ip & mask) == (networkValue & mask);
    }

    private static uint ToUInt32(IPAddress ipAddress)
    {
        var bytes = ipAddress.GetAddressBytes();
        return ((uint)bytes[0] << 24)
            | ((uint)bytes[1] << 16)
            | ((uint)bytes[2] << 8)
            | bytes[3];
    }
}

internal sealed class ConfigurationException(string message) : Exception(message);

internal sealed record UniFiClientDevice(string? HostName, string? Name, string IpAddress);

internal sealed record DnsHost(string Name, string Fqdn, string IpAddress, string ZoneName);

internal sealed record SyncSummary(int TotalClients, int ValidHosts, int UpdatedRecords, int SkippedClients);
