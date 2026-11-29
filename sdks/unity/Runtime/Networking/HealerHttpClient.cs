using System;
using System.Collections;
using System.Collections.Concurrent;
using System.Text;
using Healer.Sdk.Core;
using UnityEngine;
using UnityEngine.Networking;

namespace Healer.Sdk.Networking
{
    /// <summary>
    /// Non-blocking UnityWebRequest dispatcher for reporting exceptions to the Healer daemon.
    /// Uses bounded queuing and deterministic UnityWebRequest disposal.
    /// </summary>
    public sealed class HealerHttpClient : MonoBehaviour, IHealerTransport
    {
        private readonly ConcurrentQueue<HealerErrorPayload> _queue = new ConcurrentQueue<HealerErrorPayload>();
        private HealerConfigOptions _config;
        private bool _isFlushing;
        private const int MaxQueueSize = 32;

        public void Initialize(HealerConfigOptions config)
        {
            _config = config ?? throw new ArgumentNullException(nameof(config));
        }

        public void Enqueue(HealerErrorPayload payload)
        {
            if (payload == null || _queue.Count >= MaxQueueSize) return;
            _queue.Enqueue(payload);
        }

        private void Update()
        {
            if (!_isFlushing && !_queue.IsEmpty && _config != null && !string.IsNullOrEmpty(_config.IngestEndpoint))
            {
                StartCoroutine(FlushQueueCoroutine());
            }
        }

        private IEnumerator FlushQueueCoroutine()
        {
            _isFlushing = true;
            while (_queue.TryDequeue(out var payload))
            {
                string json = JsonUtility.ToJson(payload);
                byte[] bodyBytes = Encoding.UTF8.GetBytes(json);

                using (var request = new UnityWebRequest(_config.IngestEndpoint, UnityWebRequest.kHttpVerbPOST))
                {
                    request.uploadHandler = new UploadHandlerRaw(bodyBytes);
                    request.downloadHandler = new DownloadHandlerBuffer();
                    request.SetRequestHeader("Content-Type", "application/json");
                    request.timeout = 3;

                    yield return request.SendWebRequest();
                }
            }
            _isFlushing = false;
        }
    }
}
