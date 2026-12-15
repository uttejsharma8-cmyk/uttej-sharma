
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

class InstalledAppsScanner extends StatefulWidget {
  const InstalledAppsScanner({super.key});

  @override
  State<InstalledAppsScanner> createState() => _InstalledAppsScannerState();
}

class _InstalledAppsScannerState extends State<InstalledAppsScanner> {
  static const channel = MethodChannel('chrome_security_guard/apps');

  List<Map<String, dynamic>> apps = [];
  bool loading = true;
  String error = '';

  @override
  void initState() {
    super.initState();
    loadApps();
  }

  Future<void> loadApps() async {
    setState(() {
      loading = true;
      error = '';
    });

    try {
      final response =
          await channel.invokeMethod<List<dynamic>>('getInstalledApps');

      if (!mounted) return;

      setState(() {
        apps = (response ?? [])
            .map((e) => Map<String, dynamic>.from(e as Map))
            .toList();
        loading = false;
      });
    } on PlatformException catch (e) {
      if (!mounted) return;
      setState(() {
        error = e.message ?? 'Unable to read installed applications.';
        loading = false;
      });
    } catch (_) {
      if (!mounted) return;
      setState(() {
        error = 'Unable to load installed applications.';
        loading = false;
      });
    }
  }

  Future<void> openSettings(String packageName) async {
    try {
      await channel.invokeMethod(
        'openAppSettings',
        {'packageName': packageName},
      );
    } catch (_) {
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(content: Text('Could not open app settings.')),
      );
    }
  }

  @override
  Widget build(BuildContext context) {
    final userApps = apps.where((a) => a['isSystem'] != true).length;

    return Scaffold(
      backgroundColor: Colors.white,
      appBar: AppBar(
        title: const Text('Installed App Security'),
        backgroundColor: Colors.white,
        foregroundColor: Colors.black,
        actions: [
          IconButton(
            onPressed: loading ? null : loadApps,
            icon: const Icon(Icons.refresh),
          ),
        ],
      ),
      body: loading
          ? const Center(child: CircularProgressIndicator())
          : error.isNotEmpty
              ? Center(child: Text(error))
              : Column(
                  children: [
                    Card(
                      margin: const EdgeInsets.all(12),
                      child: ListTile(
                        leading: const Icon(Icons.security, color: Colors.green),
                        title: Text('${apps.length} installed applications'),
                        subtitle: Text('$userApps user-installed applications'),
                      ),
                    ),
                    Expanded(
                      child: ListView.builder(
                        itemCount: apps.length,
                        itemBuilder: (context, index) {
                          final app = apps[index];
                          final system = app['isSystem'] == true;

                          return ListTile(
                            leading: Icon(
                              system ? Icons.settings : Icons.android,
                              color: system ? Colors.blueGrey : Colors.green,
                            ),
                            title: Text(app['name'].toString()),
                            subtitle: Text(app['packageName'].toString()),
                            trailing: IconButton(
                              icon: const Icon(Icons.info_outline),
                              onPressed: () => openSettings(
                                app['packageName'].toString(),
                              ),
                            ),
                          );
                        },
                      ),
                    ),
                  ],
                ),
    );
  }
}
