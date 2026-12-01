// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// Compiled only with the embedded PEP (-p:IyaPep=true), as the Rust crate's
// `pep` feature.
#if IYA_PEP

using System.Text.Json.Nodes;
using IyaSec.IyaPep;

namespace IyaSec.Gnap;

/// <summary>What a receiver asks of a PEP. The package's Pep is sealed, so tests supply their own.</summary>
public interface IPepSignals
{
    string Mode { get; }
    long PermitCacheMs { get; }
    string Application { get; }
    void SetEventStream(EventStream state);
    bool OnPolicyEvent(JsonNode payload);
}

/// <summary>
/// Wires IyaSec.IyaPep into this GNAP client. The engine is not vendored.
/// pdpUrl is the grant endpoint's realm, not idTokenIssuer. The PEP's key is
/// compared with SigningKey.PemThumbprint, not a thumbprint of our own.
/// </summary>
public static class EmbeddedPep
{
    public const string PoliciesChangedEvent = "urn:iya:sts:secevent:event-type:pep-policies-changed";
    public const string SameKey = "pep.assertionKey is the GNAP client instance key (privateKey); the PEP needs a key of its own";

    public static string DefaultPdpUrl(string grantEndpoint)
    {
        if (string.IsNullOrEmpty(grantEndpoint) || !Uri.TryCreate(grantEndpoint, UriKind.Absolute, out var parts)) return "";
        if (parts.Scheme != "https" && parts.Scheme != "http") return "";
        if (string.IsNullOrEmpty(parts.Host)) return "";
        var origin = parts.Scheme + "://" + parts.Authority;
        var segments = parts.AbsolutePath.Split('/', StringSplitOptions.RemoveEmptyEntries);
        if (segments.Length >= 2 && segments[0] == "realm" && segments[1] != "")
            return origin + "/realm/" + segments[1];
        return origin;
    }

    public static string SubjectId(Person person)
    {
        if (person == null) return "";
        if (!string.IsNullOrEmpty(person.Uid)) return person.Uid;
        var username = JsonUtil.Str(person.Claims?["username"]);
        if (!string.IsNullOrEmpty(username)) return username;
        if (!string.IsNullOrEmpty(person.PreferredUsername)) return person.PreferredUsername;
        return person.Sub ?? "";
    }

    public static Subject SubjectFor(Person person)
    {
        var claims = person?.Claims;
        var properties = claims == null ? JNode.Object() : JNode.Parse(JsonUtil.Dump(claims)) ?? JNode.Object();
        // As Rust's subject_for: acr and amr from the person when the claims
        // lack them, so a grant whose assertion did not carry them still sends
        // what iya-sts said of the sign-in.
        if (person != null && !string.IsNullOrEmpty(person.Acr) && properties.Get("acr") == null)
            properties.Set("acr", JNode.FromString(person.Acr));
        if (person != null && person.Amr != null && person.Amr.Count > 0 && properties.Get("amr") == null)
        {
            var amr = JNode.Array();
            foreach (var method in person.Amr) amr.Items.Add(JNode.FromString(method));
            properties.Set("amr", amr);
        }
        return Subject.User(SubjectId(person), properties);
    }

    public static bool WantsEvents(IPepSignals pep)
    {
        if (pep == null) return false;
        return string.Equals(pep.Mode, "local", StringComparison.OrdinalIgnoreCase) || pep.PermitCacheMs > 0;
    }

    public static bool WantsEvents(Pep pep) => pep != null && WantsEvents(Signals(pep));

    public static IPepSignals Signals(Pep pep) => pep == null ? null : new PackageSignals(pep);

    public static Access MakeAccess(string action, string resourceType, string resourceId, JsonNode actionProperties = null, JsonNode resourceProperties = null, JsonNode context = null)
    {
        var access = Access.Of(action, resourceType ?? "", resourceId ?? "");
        if (actionProperties != null) access.ActionProperties = ToJNode(actionProperties);
        if (resourceProperties != null) access.ResourceProperties = ToJNode(resourceProperties);
        if (context != null) access.Context = ToJNode(context);
        return access;
    }

    public static Dictionary<string, object> StatusView(Pep pep)
    {
        if (pep == null) return new Dictionary<string, object>();
        var raw = pep.Status();
        return new Dictionary<string, object>
        {
            ["name"] = raw.Name,
            ["mode"] = raw.Mode.AsString(),
            ["application"] = raw.Application,
            ["registered"] = raw.Registered,
            ["running"] = raw.Running,
            ["holdsPolicy"] = raw.HoldsPolicy,
            ["policyCount"] = raw.PolicyCount,
            ["syncToken"] = raw.SyncToken ?? "",
            ["decisions"] = raw.Decisions,
            ["allowed"] = raw.Allowed,
            ["refused"] = raw.Refused,
            ["unavailable"] = raw.Unavailable,
            ["undischargeable"] = raw.Undischargeable,
            ["recordsQueued"] = raw.RecordsQueued,
            ["recordsShipped"] = raw.RecordsShipped,
            ["recordsDropped"] = raw.RecordsDropped,
            ["keyThumbprint"] = raw.KeyThumbprint,
            ["lastError"] = raw.LastError ?? "",
            ["pdpUrl"] = raw.PdpUrl,
            ["protocolVersion"] = raw.ProtocolVersion,
            ["eventStream"] = raw.EventStream.AsString(),
            ["eventsReceived"] = raw.EventsReceived,
            ["eventsIgnored"] = raw.EventsIgnored,
            ["catalogueToken"] = raw.CatalogueToken,
            ["catalogueSubjectProperties"] = raw.CatalogueSubjectProperties,
            ["pulls"] = raw.Pulls,
            ["pullsChanged"] = raw.PullsChanged,
            ["pullFailures"] = raw.PullFailures,
            ["heartbeats"] = raw.Heartbeats,
            ["heartbeatFailures"] = raw.HeartbeatFailures,
            ["registrations"] = raw.Registrations,
            ["permitCacheEntries"] = raw.PermitCacheEntries,
            ["permitCacheHits"] = raw.PermitCacheHits,
            ["meanDecisionMicros"] = raw.MeanDecisionMicros,
            ["maxDecisionMicros"] = raw.MaxDecisionMicros,
            ["uptimeMs"] = raw.Uptime,
            ["sincePolicyUpdateMs"] = raw.SincePolicyUpdate,
            ["sinceLastPullMs"] = raw.SinceLastPull,
            ["untilNextPullMs"] = raw.UntilNextPull,
            ["sinceLastHeartbeatMs"] = raw.SinceLastHeartbeat,
            ["untilNextHeartbeatMs"] = raw.UntilNextHeartbeat,
            ["sinceLastEventMs"] = raw.SinceLastEvent,
        };
    }

    public static Pep Build(JsonObject section, string grantEndpoint, string application, bool signals, string tlsCa, string baseDir, ClientKey clientKey)
    {
        if (section == null) throw new GnapException("config", "pep must be an object");
        var mapped = JsonUtil.Obj(section.DeepClone()) ?? throw new GnapException("config", "pep must be an object");
        if (!mapped.ContainsKey("signals")) mapped["signals"] = signals;
        if (!mapped.ContainsKey("tlsCa") && !string.IsNullOrEmpty(tlsCa) && tlsCa.Contains("-----BEGIN", StringComparison.Ordinal))
            mapped["tlsCa"] = tlsCa;
        var keyPath = JsonUtil.Str(mapped["assertionKey"]);
        if (!string.IsNullOrEmpty(keyPath) && !Path.IsPathRooted(keyPath))
        {
            var root = string.IsNullOrEmpty(baseDir) ? Directory.GetCurrentDirectory() : baseDir;
            mapped["assertionKey"] = Path.GetFullPath(Path.Combine(root, keyPath));
        }
        Pep pep;
        try
        {
            var node = JNode.Parse(JsonUtil.Dump(mapped)) ?? throw new GnapException("config", "pep must be an object");
            var config = PepConfig.FromJson(node, DefaultPdpUrl(grantEndpoint), application ?? "");
            pep = Pep.Create(config);
        }
        catch (GnapException) { throw; }
        catch (PepException err) { throw new GnapException("config", Detail(err), err); }
        catch (Exception err) { throw new GnapException("config", string.IsNullOrWhiteSpace(err.Message) ? "the PEP rejected the configuration" : err.Message.Trim(), err); }
        var clientThumb = clientKey == null ? null : SigningKey.PemThumbprint(clientKey.PrivatePem());
        string pepThumb = null;
        try { pepThumb = pep.KeyThumbprint(); }
        catch (PepException) { pepThumb = null; }
        if (!string.IsNullOrEmpty(clientThumb) && !string.IsNullOrEmpty(pepThumb) && clientThumb == pepThumb)
            throw new GnapException("config", SameKey);
        return pep;
    }

    public static void Start(Pep pep)
    {
        if (pep == null) return;
        try { pep.Start(); }
        catch (GnapException) { throw; }
        catch (PepException err) { throw new GnapException("config", string.IsNullOrWhiteSpace(Detail(err)) ? "the PEP did not start" : Detail(err), err); }
        catch (Exception err) { throw new GnapException("config", string.IsNullOrWhiteSpace(err.Message) ? "the PEP did not start" : err.Message.Trim(), err); }
    }

    static JNode ToJNode(JsonNode node) => node == null ? JNode.Object() : JNode.Parse(JsonUtil.Dump(node)) ?? JNode.Object();

    static string Detail(PepException err) => string.IsNullOrWhiteSpace(err.Detail) ? (err.Message ?? "").Trim() : err.Detail.Trim();

    sealed class PackageSignals : IPepSignals
    {
        readonly Pep pep;
        public PackageSignals(Pep pep) { this.pep = pep; }
        public string Mode => pep.Config().Mode.AsString();
        public long PermitCacheMs => pep.Config().PermitCacheMs;
        public string Application => pep.Config().Application ?? "";
        public void SetEventStream(EventStream state) => pep.SetEventStream(state);
        public bool OnPolicyEvent(JsonNode payload) => pep.OnPolicyEvent(payload == null ? JNode.Object() : JNode.Parse(JsonUtil.Dump(payload)) ?? JNode.Object());
    }
}
#endif
