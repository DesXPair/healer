using System;
using Healer.Sdk.Core;
using UnityEngine;
using UnityEngine.Video;

namespace Healer.Sdk.MediaPlayer
{
    /// <summary>
    /// Cross-platform adaptive video/HLS controller with automatic error reporting
    /// and deterministic resource disposal across WebGL (TMA), Android, and iOS.
    /// </summary>
    public sealed class CrossPlatformVideoController : IDisposable
    {
        private readonly VideoPlayer _player;
        private readonly HealerErrorReporter _reporter;
        private bool _disposed;

        public CrossPlatformVideoController(VideoPlayer player, HealerErrorReporter reporter = null)
        {
            _player = player ?? throw new ArgumentNullException(nameof(player));
            _reporter = reporter;
            _player.errorReceived += OnVideoErrorReceived;
            _player.prepareCompleted += OnPrepareCompleted;
        }

        public void PlayUrl(string mediaUrl)
        {
            if (_disposed) throw new ObjectDisposedException(nameof(CrossPlatformVideoController));
            if (string.IsNullOrWhiteSpace(mediaUrl)) throw new ArgumentException("Media URL cannot be empty.", nameof(mediaUrl));

            _player.source = VideoSource.Url;
            _player.url = mediaUrl;
            _player.playOnAwake = false;
            _player.Prepare();
        }

        private void OnPrepareCompleted(VideoPlayer source)
        {
            if (!_disposed) source.Play();
        }

        private void OnVideoErrorReceived(VideoPlayer source, string message)
        {
            _reporter?.ReportException(
                new InvalidOperationException($"Media playback failure ({source.url}): {message}"),
                "CrossPlatformVideoController"
            );
        }

        public void Dispose()
        {
            if (_disposed) return;
            _disposed = true;
            if (_player != null)
            {
                _player.errorReceived -= OnVideoErrorReceived;
                _player.prepareCompleted -= OnPrepareCompleted;
                _player.Stop();
            }
        }
    }
}
