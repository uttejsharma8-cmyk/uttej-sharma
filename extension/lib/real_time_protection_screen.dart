
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'services/url_security_service.dart';

class RealTimeProtectionScreen extends StatefulWidget {
  const RealTimeProtectionScreen({super.key});

  @override
  State<RealTimeProtectionScreen> createState() =>
      _RealTimeProtectionScreenState();
}

class _RealTimeProtectionScreenState
    extends State<RealTimeProtectionScreen> {
  static const MethodChannel _channel =
      MethodChannel('chrome_security_guard/notifications');

  bool _loading = false;
  bool _accessEnabled = false;
  List<Map<String, dynamic>> _links = [];
  String _status = 'Protection is waiting for notification access.';
  String? _lastResult;

  @override
  void initState() {
    super.initState();
    _refresh();
  }

  Future<void> _refresh() async {
    setState(() => _loading = true);

    try {
      final enabled = await _channel.invokeMethod<bool>(
            'isNotificationAccessEnabled',
          ) ??
          false;

      final data = await _channel.invokeMethod<List<dynamic>>(
            'getCapturedNotificationLinks',
          ) ??
          [];

      if (!mounted) return;

      setState(() {
        _accessEnabled = enabled;
        _links = data
            .whereType<Map>()
            .map((item) => Map<String, dynamic>.from(item))
            .toList();
        _status = enabled
            ? 'Notification monitoring is available.'
            : 'Enable Notification Access to monitor notification links.';
      });
    } on PlatformException catch (e) {
      if (mounted) {
        setState(() => _status = 'Monitoring error: ${e.message}');
      }
    } finally {
      if (mounted) setState(() => _loading = false);
    }
  }

  Future<void> _enableAccess() async {
    try {
      await _channel.invokeMethod('openNotificationAccessSettings');
    } on PlatformException catch (e) {
      _showMessage('Could not open settings: ${e.message}');
    }
  }

  Future<void> _scanLink(String url) async {
    setState(() {
      _loading = true;
      _lastResult = null;
    });

    try {
      final result = await UrlSecurityService.scan(url);

      if (!mounted) return;

      setState(() {
        _lastResult =
            '${result.status.name.toUpperCase()}: ${result.message}';
      });
    } catch (e) {
      if (mounted) {
        setState(() => _lastResult = 'Scan failed: $e');
      }
    } finally {
      if (mounted) setState(() => _loading = false);
    }
  }

  void _showMessage(String message) {
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(content: Text(message)),
    );
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      backgroundColor: Colors.white,
      appBar: AppBar(
        title: const Text('Real-Time Protection'),
        backgroundColor: Colors.white,
        foregroundColor: Colors.black,
        actions: [
          IconButton(
            onPressed: _refresh,
            icon: const Icon(Icons.refresh),
          ),
        ],
      ),
      body: RefreshIndicator(
        onRefresh: _refresh,
        child: ListView(
          padding: const EdgeInsets.all(16),
          children: [
            Card(
              child: ListTile(
                leading: Icon(
                  _accessEnabled ? Icons.shield : Icons.shield_outlined,
                  color: _accessEnabled ? Colors.green : Colors.orange,
                  size: 36,
                ),
                title: const Text(
                  'Protection Status',
                  style: TextStyle(fontWeight: FontWeight.bold),
                ),
                subtitle: Text(_status),
              ),
            ),
            const SizedBox(height: 12),
            if (!_accessEnabled)
              ElevatedButton(
                onPressed: _enableAccess,
                child: const Text('Enable Notification Access'),
              ),
            const SizedBox(height: 20),
            const Text(
              'Notification Links',
              style: TextStyle(fontSize: 19, fontWeight: FontWeight.bold),
            ),
            const SizedBox(height: 8),
            if (_loading)
              const Center(child: CircularProgressIndicator())
            else if (_links.isEmpty)
              const Card(
                child: Padding(
                  padding: EdgeInsets.all(16),
                  child: Text('No notification links captured yet.'),
                ),
              )
            else
              ..._links.map((item) {
                final url = item['url']?.toString() ?? '';
                final app = item['appName']?.toString() ?? 'Unknown app';

                return Card(
                  child: ListTile(
                    leading: const Icon(Icons.link),
                    title: Text(url),
                    subtitle: Text('Source: $app'),
                    trailing: IconButton(
                      tooltip: 'Scan link',
                      icon: const Icon(Icons.security),
                      onPressed: url.isEmpty ? null : () => _scanLink(url),
                    ),
                  ),
                );
              }),
            if (_lastResult != null) ...[
              const SizedBox(height: 16),
              const Text(
                'Latest Scan Result',
                style: TextStyle(fontWeight: FontWeight.bold),
              ),
              Card(
                child: Padding(
                  padding: const EdgeInsets.all(16),
                  child: Text(_lastResult!),
                ),
              ),
            ],
            const SizedBox(height: 12),
            const Text(
              'Note: This screen refreshes captured notification links '
              'and lets you scan them. It does not inspect every app '
              'or guarantee automatic background scanning.',
              style: TextStyle(color: Colors.grey, fontSize: 12),
            ),
          ],
        ),
      ),
    );
  }
}

