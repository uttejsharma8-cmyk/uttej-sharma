
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

class NotificationLinkProtectionScreen extends StatefulWidget {
  const NotificationLinkProtectionScreen({super.key});

  @override
  State<NotificationLinkProtectionScreen> createState() =>
      _NotificationLinkProtectionScreenState();
}

class _NotificationLinkProtectionScreenState
    extends State<NotificationLinkProtectionScreen>
    with WidgetsBindingObserver {
  static const MethodChannel _channel =
      MethodChannel('chrome_security_guard/notifications');

  bool _accessEnabled = false;
  bool _loading = true;
  List<Map<String, dynamic>> _links = [];

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    _loadData();
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    super.dispose();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state == AppLifecycleState.resumed) {
      _loadData();
    }
  }

  Future<void> _loadData() async {
    try {
      final enabled = await _channel.invokeMethod<bool>(
            'isNotificationAccessEnabled',
          ) ??
          false;

      final result = await _channel.invokeMethod<List<dynamic>>(
            'getCapturedNotificationLinks',
          ) ??
          [];

      if (!mounted) return;

      setState(() {
        _accessEnabled = enabled;
        _links = result
            .whereType<Map>()
            .map((item) => Map<String, dynamic>.from(item))
            .toList();
        _loading = false;
      });
    } on PlatformException catch (e) {
      if (!mounted) return;
      setState(() {
        _loading = false;
      });
      _showMessage('Error: ${e.message}');
    }
  }

  Future<void> _openSettings() async {
    try {
      await _channel.invokeMethod('openNotificationAccessSettings');
    } on PlatformException catch (e) {
      _showMessage('Could not open settings: ${e.message}');
    }
  }

  Future<void> _clearLinks() async {
    try {
      await _channel.invokeMethod('clearCapturedNotificationLinks');
      await _loadData();
      _showMessage('Captured links cleared.');
    } on PlatformException catch (e) {
      _showMessage('Error: ${e.message}');
    }
  }

  void _showMessage(String message) {
    if (!mounted) return;
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(content: Text(message)),
    );
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: const Text('Notification Protection'),
        backgroundColor: Colors.white,
        foregroundColor: Colors.black,
      ),
      backgroundColor: Colors.white,
      body: _loading
          ? const Center(child: CircularProgressIndicator())
          : RefreshIndicator(
              onRefresh: _loadData,
              child: ListView(
                padding: const EdgeInsets.all(16),
                children: [
                  Card(
                    child: Padding(
                      padding: const EdgeInsets.all(16),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          const Text(
                            'Notification Access',
                            style: TextStyle(
                              fontSize: 18,
                              fontWeight: FontWeight.bold,
                            ),
                          ),
                          const SizedBox(height: 10),
                          Text(
                            _accessEnabled ? 'Enabled' : 'Not enabled',
                            style: TextStyle(
                              color: _accessEnabled
                                  ? Colors.green
                                  : Colors.orange,
                              fontWeight: FontWeight.bold,
                            ),
                          ),
                          const SizedBox(height: 12),
                          const Text(
                            'Allow Chrome Security Guard to detect '
                            'web links appearing in notifications.',
                          ),
                          const SizedBox(height: 12),
                          ElevatedButton(
                            onPressed: _openSettings,
                            child: const Text('Enable Notification Access'),
                          ),
                        ],
                      ),
                    ),
                  ),
                  const SizedBox(height: 20),
                  Row(
                    mainAxisAlignment: MainAxisAlignment.spaceBetween,
                    children: [
                      const Text(
                        'Detected Links',
                        style: TextStyle(
                          fontSize: 18,
                          fontWeight: FontWeight.bold,
                        ),
                      ),
                      TextButton(
                        onPressed: _clearLinks,
                        child: const Text('Clear'),
                      ),
                    ],
                  ),
                  if (!_accessEnabled)
                    const Padding(
                      padding: EdgeInsets.all(12),
                      child: Text(
                        'Enable Notification Access to start collecting '
                        'notification links.',
                      ),
                    )
                  else if (_links.isEmpty)
                    const Padding(
                      padding: EdgeInsets.all(12),
                      child: Text('No notification links detected yet.'),
                    )
                  else
                    ..._links.map((item) {
                      final url = item['url']?.toString() ?? '';
                      final app = item['appName']?.toString() ??
                          item['packageName']?.toString() ??
                          'Unknown app';

                      return Card(
                        child: ListTile(
                          leading: const Icon(
                            Icons.link,
                            color: Colors.blue,
                          ),
                          title: Text(
                            url,
                            style: const TextStyle(fontSize: 14),
                          ),
                          subtitle: Text('Source: $app'),
                        ),
                      );
                    }),
                  const SizedBox(height: 16),
                  const Text(
                    'Privacy: Notification links are stored locally '
                    'on this device.',
                    style: TextStyle(color: Colors.grey, fontSize: 12),
                  ),
                ],
              ),
            ),
    );
  }
}
