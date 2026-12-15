
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

class CoreSystemIntegrationScreen extends StatefulWidget {
  const CoreSystemIntegrationScreen({super.key});

  @override
  State<CoreSystemIntegrationScreen> createState() =>
      _CoreSystemIntegrationScreenState();
}

class _CoreSystemIntegrationScreenState
    extends State<CoreSystemIntegrationScreen> {
  static const MethodChannel _notificationChannel =
      MethodChannel('chrome_security_guard/notifications');

  static const MethodChannel _appsChannel =
      MethodChannel('chrome_security_guard/apps');

  bool _notificationAccess = false;
  bool _loading = true;
  int _installedApps = 0;
  String _message = 'Checking device integration...';

  @override
  void initState() {
    super.initState();
    _checkIntegration();
  }

  Future<void> _checkIntegration() async {
    setState(() => _loading = true);

    try {
      final notificationEnabled =
          await _notificationChannel.invokeMethod<bool>(
                'isNotificationAccessEnabled',
              ) ??
              false;

      final apps =
          await _appsChannel.invokeMethod<List<dynamic>>(
                'getInstalledApps',
              ) ??
              [];

      if (!mounted) return;

      setState(() {
        _notificationAccess = notificationEnabled;
        _installedApps = apps.length;
        _message = 'Device integration check completed.';
      });
    } on PlatformException catch (e) {
      if (mounted) {
        setState(() {
          _message = 'Integration error: ${e.message}';
        });
      }
    } catch (e) {
      if (mounted) {
        setState(() {
          _message = 'Unable to check integration: $e';
        });
      }
    } finally {
      if (mounted) setState(() => _loading = false);
    }
  }

  Future<void> _openNotificationSettings() async {
    try {
      await _notificationChannel.invokeMethod(
        'openNotificationAccessSettings',
      );
    } on PlatformException catch (e) {
      _showMessage('Settings error: ${e.message}');
    }
  }

  void _showMessage(String message) {
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(content: Text(message)),
    );
  }

  Widget _statusCard(String title, String value, IconData icon) {
    return Card(
      child: ListTile(
        leading: Icon(icon, color: Colors.blue, size: 30),
        title: Text(
          title,
          style: const TextStyle(fontWeight: FontWeight.bold),
        ),
        subtitle: Text(value),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      backgroundColor: Colors.white,
      appBar: AppBar(
        title: const Text('Core System Integration'),
        backgroundColor: Colors.white,
        foregroundColor: Colors.black,
        actions: [
          IconButton(
            onPressed: _checkIntegration,
            icon: const Icon(Icons.refresh),
          ),
        ],
      ),
      body: _loading
          ? const Center(child: CircularProgressIndicator())
          : ListView(
              padding: const EdgeInsets.all(16),
              children: [
                const Text(
                  'Device Integration',
                  style: TextStyle(
                    fontSize: 22,
                    fontWeight: FontWeight.bold,
                  ),
                ),
                const SizedBox(height: 16),
                _statusCard(
                  'Notification Access',
                  _notificationAccess ? 'Enabled' : 'Not enabled',
                  Icons.notifications_active,
                ),
                _statusCard(
                  'Installed Applications',
                  '$_installedApps applications returned by Android',
                  Icons.apps,
                ),
                _statusCard(
                  'System Status',
                  _message,
                  Icons.settings_suggest,
                ),
                const SizedBox(height: 16),
                ElevatedButton.icon(
                  onPressed: _openNotificationSettings,
                  icon: const Icon(Icons.settings),
                  label: const Text('Notification Access Settings'),
                ),
                const SizedBox(height: 12),
                const Text(
                  'This module checks the Android integrations available '
                  'to Chrome Security Guard. It does not grant permissions '
                  'automatically or scan every app in the background.',
                  style: TextStyle(color: Colors.grey, fontSize: 12),
                ),
              ],
            ),
    );
  }
}
