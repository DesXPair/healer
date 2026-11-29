using System;
using System.Collections.Generic;
using System.IO;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Diagnostics;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;

namespace SentinelHeal.Sdk
{
    /// <summary>
    /// .NET 8 Global Exception Handler that asynchronously reports unhandled runtime exceptions
    /// to the local SentinelHeal host daemon (over loopback HTTP or Unix domain socket).
    /// 
    /// Setup in Program.cs:
    ///   builder.Services.AddExceptionHandler<SentinelExceptionHandler>();
    ///   builder.Services.AddProblemDetails();
    ///   ...
    ///   app.UseExceptionHandler();
    /// </summary>
    public class SentinelExceptionHandler : IExceptionHandler
    {
        private static readonly HttpClient _httpClient = new HttpClient { Timeout = TimeSpan.FromSeconds(2) };
        private readonly ILogger<SentinelExceptionHandler> _logger;
        private readonly string _sentinelUrl;
        private readonly string _gitRemote;
        private readonly string _environment;
        private readonly string _ingestKey;

        public SentinelExceptionHandler(ILogger<SentinelExceptionHandler> logger, IConfiguration config)
        {
            _logger = logger;
            _sentinelUrl = (Environment.GetEnvironmentVariable("SENTINEL_VPS_URL") 
                            ?? config["Sentinel:Url"] 
                            ?? "http://127.0.0.1:49210").TrimEnd('/');

            _gitRemote = Environment.GetEnvironmentVariable("SENTINEL_GIT_REMOTE") 
                         ?? config["Sentinel:GitRemote"] 
                         ?? string.Empty;

            _environment = Environment.GetEnvironmentVariable("ASPNETCORE_ENVIRONMENT") ?? "Production";
            _ingestKey = (Environment.GetEnvironmentVariable("SENTINEL_INGEST_KEY")
                          ?? config["Sentinel:IngestKey"]
                          ?? string.Empty).Trim();
        }

        public async ValueTask<bool> TryHandleAsync(
            HttpContext httpContext,
            Exception exception,
            CancellationToken cancellationToken)
        {
            // Fire-and-forget reporting to avoid delaying error response
            _ = Task.Run(async () =>
            {
                try
                {
                    var payload = new
                    {
                        exception_type = exception.GetType().FullName ?? exception.GetType().Name,
                        message = exception.Message,
                        stack_trace = exception.ToString(),
                        git_remote = _gitRemote,
                        container_name = Environment.MachineName,
                        environment = _environment,
                        metadata = new Dictionary<string, object>
                        {
                            ["http_method"] = httpContext.Request.Method,
                            ["path"] = httpContext.Request.Path.Value ?? "/",
                            ["trace_identifier"] = httpContext.TraceIdentifier,
                            ["dotnet_version"] = Environment.Version.ToString()
                        }
                    };

                    string jsonString = JsonSerializer.Serialize(payload);
                    using var content = new StringContent(jsonString, Encoding.UTF8, "application/json");
                    using var request = new HttpRequestMessage(HttpMethod.Post, $"{_sentinelUrl}/api/v1/ingest")
                    {
                        Content = content
                    };
                    if (!string.IsNullOrEmpty(_ingestKey))
                    {
                        request.Headers.Add("X-Sentinel-Ingest-Key", _ingestKey);
                    }

                    using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(2));
                    var response = await _httpClient.SendAsync(request, cts.Token);
                }
                catch (Exception ex)
                {
                    // Fail silently so customer application is never interrupted by telemetry failure
                    _logger.LogDebug(ex, "SentinelHeal exception telemetry send skipped.");
                }
            });

            // Return false to allow downstream ProblemDetails or custom status handlers to execute
            return false;
        }
    }
}
