using System;
using System.Collections.Generic;

namespace Healer.Sdk.Core
{
    /// <summary>
    /// Runtime configuration for the Healer Unity SDK.
    /// Secrets and endpoints must always be injected at runtime via environment or server config.
    /// </summary>
    [Serializable]
    public sealed class HealerConfigOptions
    {
        public string IngestEndpoint { get; set; }
        public string GitRemote { get; set; }
        public string EnvironmentName { get; set; } = "production";
        public string ContainerOrAppName { get; set; } = "unity-client";
        public int MaxQueuedEvents { get; set; } = 32;

        public static HealerConfigOptions FromEnvironment(string fallbackEndpoint = "http://127.0.0.1:49210")
        {
            string envUrl = Environment.GetEnvironmentVariable("SENTINEL_VPS_URL") ?? fallbackEndpoint;
            string gitRemote = Environment.GetEnvironmentVariable("SENTINEL_GIT_REMOTE") ?? string.Empty;
            string envName = Environment.GetEnvironmentVariable("HEALER_ENVIRONMENT") ?? "production";
            return new HealerConfigOptions
            {
                IngestEndpoint = envUrl.TrimEnd('/') + "/api/v1/ingest",
                GitRemote = gitRemote,
                EnvironmentName = envName
            };
        }
    }

    [Serializable]
    public sealed class HealerErrorPayload
    {
        public string exception_type;
        public string message;
        public string stack_trace;
        public string git_remote;
        public string container_name;
        public string environment;
        public string platform;
        public string unity_version;
    }

    public interface IHealerTransport
    {
        void Enqueue(HealerErrorPayload payload);
    }
}
