
import 'dart:async';
import 'package:flutter/foundation.dart';
import 'package:receive_sharing_intent/receive_sharing_intent.dart';

class ShareLinkReceiver {
  StreamSubscription<List<SharedMediaFile>>? _subscription;

  Future<void> initialize(
    Future<void> Function(String url) onLinkReceived,
  ) async {
    // Listen for links shared while the app is already open.
    _subscription =
        ReceiveSharingIntent.instance.getMediaStream().listen(
      (items) {
        _processItems(items, onLinkReceived);
      },
      onError: (error) {
        debugPrint('Sharing error: $error');
      },
    );

    // Check whether a link opened the app from a closed state.
    try {
      final initialItems =
          await ReceiveSharingIntent.instance.getInitialMedia();

      await _processItems(initialItems, onLinkReceived);

      await ReceiveSharingIntent.instance.reset();
    } catch (error) {
      debugPrint('Initial sharing error: $error');
    }
  }

  Future<void> _processItems(
    List<SharedMediaFile> items,
    Future<void> Function(String url) onLinkReceived,
  ) async {
    for (final item in items) {
      if (item.type == SharedMediaType.text ||
          item.type == SharedMediaType.url) {
        final text = item.path.trim();

        final urlPattern = RegExp(r'https?://\S+');
        final match = urlPattern.firstMatch(text);

        if (match != null) {
          final url = match.group(0)!
              .replaceAll(RegExp(r'[.,;!?]+$'), '');

          await onLinkReceived(url);
          return;
        }
      }
    }
  }

  void dispose() {
    _subscription?.cancel();
  }
}
