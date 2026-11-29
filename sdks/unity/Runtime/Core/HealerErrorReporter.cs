using System;
using System.Collections.Concurrent;
using System.Threading.Tasks;
using UnityEngine;

namespace Healer.Sdk.Core
{
    /// <summary>
    /// Captures unhandled Unity exceptions, error logs, and background Task exceptions
    /// across WebGL (Telegram Mini App), Android, and iOS, forwarding them non-blockingly.
    /// </summary>
    public sealed class HealerErrorReporter : IDisposable
    {
        private readonly HealerConfigOptions _config;
        private readonly IHealerTransport _transport;
        private readonly ConcurrentQueue<string> _recentFingerprints = new ConcurrentQueue<string>();
        private bool _isRegistered;
        private bool _disposed;

        public HealerErrorReporter(HealerConfigOptions config, IHealerTransport transport)
        {
            _config = config ?? throw new ArgumentNullException(nameof(config));
            _transport = transport ?? throw new ArgumentNullException(nameof(transport));
        }

        public void Register()
        {
            if (_disposed || _isRegistered) return;
            Application.logMessageReceivedThreaded += OnUnityLogReceived;
            TaskScheduler.UnobservedTaskException += OnUnobservedTaskException;
            _isRegistered = true;
        }

        public void ReportException(Exception ex, string contextLabel = "")
        {
            if (_disposed || ex == null) return;
            string typeName = ex.GetType().FullName ?? "Exception";
            string msg = string.IsNullOrEmpty(contextLabel) ? ex.Message : $"[{contextLabel}] {ex.Message}";
            DispatchPayload(typeName, msg, ex.StackTrace ?? ex.ToString());
        }

        private void OnUnityLogReceived(string condition, string stackTrace, LogType type)
        {
            if (_disposed) return;
            if (type != LogType.Exception && type != LogType.Assert) return;
            DispatchPayload(type.ToString(), condition ?? "UnityException", stackTrace ?? string.Empty);
        }

        private void OnUnobservedTaskException(object sender, UnobservedTaskExceptionEventArgs e)
        {
            if (_disposed || e.Exception == null) return;
            ReportException(e.Exception.GetBaseException(), "UnobservedTask");
        }

        private void DispatchPayload(string exceptionType, string message, string stackTrace)
        {
            string key = $"{exceptionType}:{message}";
            if (_recentFingerprints.Count >= _config.MaxQueuedEvents)
            {
                _recentFingerprints.TryDequeue(out _);
            }
            _recentFingerprints.Enqueue(key);

            var payload = new HealerErrorPayload
            {
                exception_type = exceptionType,
                message = message,
                stack_trace = stackTrace,
                git_remote = _config.GitRemote,
                container_name = _config.ContainerOrAppName,
                environment = _config.EnvironmentName,
                platform = Application.platform.ToString(),
                unity_version = Application.unityVersion
            };

            _transport.Enqueue(payload);
        }

        public void Dispose()
        {
            if (_disposed) return;
            _disposed = true;
            if (_isRegistered)
            {
                Application.logMessageReceivedThreaded -= OnUnityLogReceived;
                TaskScheduler.UnobservedTaskException -= OnUnobservedTaskException;
                _isRegistered = false;
            }
        }
    }
}
