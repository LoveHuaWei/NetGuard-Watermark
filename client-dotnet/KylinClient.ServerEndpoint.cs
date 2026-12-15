using System;
using System.IO;
using System.Text;

namespace NetGuard.Kylin
{
    /// <summary>
    /// Reads the server endpoint from server.conf under the machine config root.
    /// Returns "host:port" on success, null on any failure (fail-closed).
    /// </summary>
    public interface IServerEndpointSource
    {
        string TryRead();
    }

    /// <summary>
    /// File-backed endpoint source. Reads MachineConfigRoot/server.conf.
    /// Exact format: single line "host:port". Any violation, missing file,
    /// or IOException yields null (unconfigured / fail-closed).
    /// </summary>
    public sealed class KylinServerEndpointFileSource : IServerEndpointSource
    {
        private readonly KylinPolicyStore _store;

        public KylinServerEndpointFileSource(KylinPolicyStore store)
        {
            _store = store ?? throw new ArgumentNullException("store");
        }

        public string TryRead()
        {
            try
            {
                string path = Path.Combine(_store.MachineConfigRoot, "server.conf");
                if (!File.Exists(path)) return null;
                string text = File.ReadAllText(path, Encoding.UTF8).Trim();
                if (text.Length == 0) return null;
                // Must contain exactly one colon.
                int firstColon = text.IndexOf(':');
                if (firstColon < 0) return null;
                if (text.IndexOf(':', firstColon + 1) >= 0) return null;
                string host = text.Substring(0, firstColon);
                string portText = text.Substring(firstColon + 1);
                // Host must be non-empty, no scheme, no spaces, no slashes.
                if (host.Length == 0) return null;
                if (host.IndexOf("://", StringComparison.Ordinal) >= 0) return null;
                if (host.IndexOf('/') >= 0) return null;
                if (host.IndexOf('\\') >= 0) return null;
                for (int i = 0; i < host.Length; i++)
                    if (char.IsWhiteSpace(host[i])) return null;
                // Port must be decimal 1..65535.
                if (portText.Length == 0) return null;
                for (int i = 0; i < portText.Length; i++)
                    if (portText[i] < '0' || portText[i] > '9') return null;
                int port;
                if (!int.TryParse(portText, System.Globalization.NumberStyles.None,
                    System.Globalization.CultureInfo.InvariantCulture, out port)) return null;
                if (port < 1 || port > 65535) return null;
                return host + ":" + port;
            }
            catch (IOException) { return null; }
            catch (UnauthorizedAccessException) { return null; }
        }
    }

    /// <summary>
    /// Converts a "host:port" endpoint into a URL base for the Watch v1 transport.
    /// F24: http prefix conversion belongs to daemon assembly; https is not supported
    /// at this stage (manual note required).
    /// </summary>
    public static class KylinEndpointUrl
    {
        public static string ToUrlBase(string hostPort)
        {
            if (hostPort == null) return null;
            return "http://" + hostPort;
        }
    }
}
