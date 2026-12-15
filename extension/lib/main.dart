import 'qr_scanner_screen.dart';
import 'apk_scanner.dart';
import 'dart:convert';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:shared_preferences/shared_preferences.dart';
import 'share_link_receiver.dart';
import 'models/security_result.dart';
import 'services/url_security_service.dart';
import 'screens/security_result_screen.dart';
import 'installed_apps_scanner.dart';
import 'notification_link_protection_screen.dart';
import 'real_time_protection_screen.dart';
import 'security_dashboard_screen.dart';
import 'core_system_integration_screen.dart';

void main() {
  runApp(const ChromeSecurityGuard());
}

class ChromeSecurityGuard extends StatelessWidget {
  const ChromeSecurityGuard({super.key});

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      debugShowCheckedModeBanner: false,
      title: 'Chrome Security Guard',
      theme: ThemeData(
        scaffoldBackgroundColor: const Color(0xFFF7F8FA),
        colorScheme: ColorScheme.fromSeed(
          seedColor: const Color(0xFF2457D6),
        ),
        useMaterial3: true,
      ),
      home: const HomeScreen(),
    );
  }
}

class HomeScreen extends StatefulWidget {
  const HomeScreen({super.key});

  @override
  State<HomeScreen> createState() => _HomeScreenState();
}

class _HomeScreenState extends State<HomeScreen> {
  final TextEditingController urlController =
      TextEditingController();

  String status = 'Ready to protect you';
  bool isScanning = false;

  Map<String, dynamic>? scanResult;
  SecurityResult? latestSecurityResult;

  List<Map<String, dynamic>> scanHistory = [];

  final ShareLinkReceiver shareLinkReceiver = ShareLinkReceiver();

  @override
  void initState() {
    super.initState();
    loadHistory();
    startShareListener();
  }

  // Starts listening for links shared from other apps (WhatsApp, Chrome, etc.).
  Future<void> startShareListener() async {
    try {
      await shareLinkReceiver.initialize(onSharedLink);
    } catch (error) {
      debugPrint('Could not start share listener: $error');
    }
  }

  // Called when a link is shared to this app: fill the box and scan it.
  Future<void> onSharedLink(String url) async {
    if (!mounted || isScanning) return;
    urlController.text = url;
    await scanUrl();
  }

  Future<void> loadHistory() async {
    final prefs = await SharedPreferences.getInstance();
    final savedHistory = prefs.getStringList('scan_history') ?? [];

    final loaded = <Map<String, dynamic>>[];

    for (final item in savedHistory) {
      try {
        final decoded = jsonDecode(item);
        if (decoded is Map) {
          loaded.add(Map<String, dynamic>.from(decoded));
        }
      } catch (_) {
        // Skip damaged history entries.
      }
    }

    if (!mounted) return;

    setState(() {
      scanHistory = loaded;
    });
  }

  Future<void> saveHistory() async {
    final prefs = await SharedPreferences.getInstance();

    final savedItems = scanHistory
        .map((item) => jsonEncode(item))
        .toList();

    await prefs.setStringList('scan_history', savedItems);
  }

  // Reads the clipboard only after the user taps the clipboard button.
  Future<void> scanClipboardLink() async {
    try {
      final clipboardData = await Clipboard.getData(Clipboard.kTextPlain);
      final copiedText = clipboardData?.text?.trim() ?? '';

      if (!mounted) return;

      if (copiedText.isEmpty) {
        setState(() {
          status = 'No text found in clipboard.';
        });
        return;
      }

      // Accept a complete HTTP(S) URL or a plain domain such as example.com.
      final candidate = copiedText.startsWith('http://') ||
              copiedText.startsWith('https://')
          ? copiedText
          : 'https://$copiedText';
      final uri = Uri.tryParse(candidate);

      final isValidWebLink = uri != null &&
          (uri.scheme == 'http' || uri.scheme == 'https') &&
          uri.host.isNotEmpty &&
          uri.host.contains('.') &&
          !copiedText.contains(RegExp(r'\s'));

      if (!isValidWebLink) {
        setState(() {
          status = 'Clipboard does not contain a valid website link.';
        });
        return;
      }

      urlController.text = candidate;
      await scanUrl();
    } catch (error) {
      if (!mounted) return;
      setState(() {
        status = 'Could not read clipboard. Please try again.';
      });
      debugPrint('Clipboard read error: $error');
    }
  }

  Future<void> scanUrl() async {
    final url = urlController.text.trim();

    if (url.isEmpty) {
      setState(() {
        status = 'Please enter a URL first';
        scanResult = null;
        latestSecurityResult = null;
      });
      return;
    }

    setState(() {
      isScanning = true;
      status = 'Scanning website...';
      scanResult = null;
      latestSecurityResult = null;
    });

    // Module 1 performs URL validation, local risk checks and backend lookup.
    final security = await UrlSecurityService.scan(url);
    if (!mounted) return;

    // Preserve the real backend response for the existing result card/history.
    // Never invent VirusTotal detection counts when the backend did not return them.
    final result = Map<String, dynamic>.from(security.backendData);
    result.putIfAbsent('url', () => security.target);
    result.putIfAbsent('message', () => security.message);
    result.putIfAbsent('warnings', () => security.findings);

    if (!result.containsKey('status')) {
      switch (security.status) {
        case SecurityStatus.safe:
          result['status'] = 'checked';
          break;
        case SecurityStatus.suspicious:
          result['status'] = 'warning';
          break;
        case SecurityStatus.malicious:
          result['status'] = 'malicious';
          break;
        case SecurityStatus.unknown:
          result['status'] = 'needs_verification';
          break;
      }
    }

    final reputation = result['reputation'] is Map
        ? Map<String, dynamic>.from(result['reputation'] as Map)
        : <String, dynamic>{};

    debugPrint('ANDROID SECURITY RESULT: ${jsonEncode(result)}');
    final String legacyStatus = result['status']?.toString() ?? 'unknown';

    final record = <String, dynamic>{
      'url': security.target,
      'time': security.scannedAt.toIso8601String(),
      'status': legacyStatus,
      'message': security.message,
      'reputationStatus': reputation['status'] ?? 'unknown',
      'malicious': reputation['malicious'],
      'suspicious': reputation['suspicious'],
      'harmless': reputation['harmless'],
      'warnings': security.findings,
    };

    setState(() {
      isScanning = false;
      latestSecurityResult = security;
      scanResult = result;
      status = security.message;

      scanHistory.insert(0, record);
      if (scanHistory.length > 100) {
        scanHistory.removeRange(100, scanHistory.length);
      }
    });

    await saveHistory();
  }

  Future<void> clearHistory() async {
    final confirm = await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        title: const Text('Clear scan history?'),
        content: const Text(
          'This will delete all saved scan records.',
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(context, false),
            child: const Text('Cancel'),
          ),
          TextButton(
            onPressed: () => Navigator.pop(context, true),
            child: const Text('Clear'),
          ),
        ],
      ),
    );

    if (confirm != true) return;

    setState(() {
      scanHistory.clear();
    });

    await saveHistory();
  }

  // Green is reserved for a completed reputation check with zero detections.
  // Unknown or incomplete results are never presented as safe.
  Color statusColorFor(Map<String, dynamic>? result) {
    if (result == null) return Colors.grey;

    final reputation =
        result['reputation'] as Map<String, dynamic>? ?? {};
    final malicious = reputation['malicious'];
    final suspicious = reputation['suspicious'];
    final reputationStatus = reputation['status'];
    final warnings = result['warnings'];

    if (result['status'] == 'error' ||
        reputationStatus == 'error' ||
        reputationStatus == 'rate_limited') {
      return Colors.grey;
    }

    if (malicious is num && malicious > 0) {
      return Colors.red;
    }

    if (suspicious is num && suspicious > 0) {
      return Colors.orange;
    }

    if (result['status'] == 'warning' ||
        (warnings is List && warnings.isNotEmpty)) {
      return Colors.orange;
    }

    // A successful check and both numeric zero counts are required for green.
    if (reputationStatus == 'checked' &&
        malicious is num &&
        malicious == 0 &&
        suspicious is num &&
        suspicious == 0) {
      return Colors.green;
    }

    return Colors.orange;
  }

  Widget buildScanDetails() {
    final result = scanResult!;

    final reputation =
        result['reputation'] as Map<String, dynamic>? ?? {};

    final warnings = result['warnings'] is List
        ? List<String>.from(result['warnings'])
        : <String>[];

    final malicious = reputation['malicious'];
    final suspicious = reputation['suspicious'];
    final harmless = reputation['harmless'];

    final isDangerous =
        malicious is num && malicious > 0;

    final isSuspicious =
        suspicious is num && suspicious > 0;

    final isError =
        result['status'] == 'error' ||
        reputation['status'] == 'error' ||
        reputation['status'] == 'rate_limited';

    final resultColor = statusColorFor(result);

    return Container(
      width: double.infinity,
      margin: const EdgeInsets.only(top: 15),
      padding: const EdgeInsets.all(15),
      decoration: BoxDecoration(
        color: resultColor.withValues(alpha: 0.08),
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: resultColor),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(
            isError
                ? 'SCAN ERROR'
                : isDangerous
                    ? 'MALICIOUS DETECTIONS REPORTED'
                    : isSuspicious
                        ? 'SUSPICIOUS DETECTIONS REPORTED'
                    : result['status'] == 'warning'
                        ? 'URL WARNING SIGNS FOUND'
                        : reputation['status'] == 'checked'
                            ? 'NO DETECTIONS REPORTED'
                            : result['status'] == 'needs_verification'
                                ? 'NEEDS VERIFICATION'
                                : 'SCAN RESULT',
            style: TextStyle(
              fontWeight: FontWeight.bold,
              color: resultColor,
            ),
          ),
          const SizedBox(height: 12),
          Text('URL: ${result['url'] ?? urlController.text}'),
          const SizedBox(height: 10),
          Text('Reputation: ${reputation['status'] ?? 'Unknown'}'),
          Text('Malicious: ${malicious ?? 'Not available'}'),
          Text('Suspicious: ${suspicious ?? 'Not available'}'),
          Text('Harmless: ${harmless ?? 'Not available'}'),
          const SizedBox(height: 10),
          Text(
            reputation['message']?.toString() ??
                result['message']?.toString() ??
                'No reputation information available.',
          ),
          if (warnings.isNotEmpty) ...[
            const SizedBox(height: 12),
            const Text(
              'URL Warnings:',
              style: TextStyle(fontWeight: FontWeight.bold),
            ),
            ...warnings.map(
              (warning) => Padding(
                padding: const EdgeInsets.only(top: 5),
                child: Text('• $warning'),
              ),
            ),
          ],
          if (latestSecurityResult != null) ...[
            const SizedBox(height: 12),
            SizedBox(
              width: double.infinity,
              child: OutlinedButton.icon(
                icon: const Icon(Icons.receipt_long),
                label: const Text('View Detailed Security Report'),
                onPressed: () {
                  Navigator.push(
                    context,
                    MaterialPageRoute(
                      builder: (context) => SecurityResultScreen(
                        result: latestSecurityResult!,
                      ),
                    ),
                  );
                },
              ),
            ),
          ],
          const SizedBox(height: 10),
          const Text(
            'No detections does not guarantee that a website is safe.',
            style: TextStyle(
              fontSize: 12,
              color: Colors.grey,
            ),
          ),
        ],
      ),
    );
  }

  @override
  void dispose() {
    shareLinkReceiver.dispose();
    urlController.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        backgroundColor: Colors.white,
        title: const Text(
          'Chrome Security Guard',
          style: TextStyle(
            fontWeight: FontWeight.bold,
            fontSize: 19,
          ),
        ),
        leading: const Icon(
          Icons.shield,
          color: Color(0xFF2457D6),
        ),
        actions: [
          IconButton(
            tooltip: 'Scan History',
            icon: const Icon(
              Icons.history,
              color: Color(0xFF2457D6),
            ),
            onPressed: () {
              Navigator.push(
                context,
                MaterialPageRoute(
                  builder: (context) => HistoryScreen(
                    history: scanHistory,
                    onClear: clearHistory,
                  ),
                ),
              );
            },
          ),
        ],
      ),
      body: SingleChildScrollView(
        padding: const EdgeInsets.all(20),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            const Text(
              'Welcome!',
              style: TextStyle(
                fontSize: 26,
                fontWeight: FontWeight.bold,
              ),
            ),
            const SizedBox(height: 6),
            const Text(
              'Your digital safety starts here.',
              style: TextStyle(
                color: Colors.grey,
                fontSize: 15,
              ),
            ),
            const SizedBox(height: 25),
            Container(
              width: double.infinity,
              padding: const EdgeInsets.all(20),
              decoration: BoxDecoration(
                color: Colors.white,
                borderRadius: BorderRadius.circular(18),
              ),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  const Icon(
                    Icons.link,
                    color: Color(0xFF2457D6),
                    size: 32,
                  ),
                  const SizedBox(height: 12),
                  const Text(
                    'Scan a Website',
                    style: TextStyle(
                      fontSize: 20,
                      fontWeight: FontWeight.bold,
                    ),
                  ),
                  const SizedBox(height: 8),
                  const Text(
                    'Enter a website link to check it.',
                    style: TextStyle(color: Colors.grey),
                  ),
                  const SizedBox(height: 18),
                  TextField(
                    controller: urlController,
                    keyboardType: TextInputType.url,
                    decoration: InputDecoration(
                      hintText: 'https://example.com',
                      prefixIcon: const Icon(Icons.language),
                      border: OutlineInputBorder(
                        borderRadius: BorderRadius.circular(12),
                      ),
                    ),
                  ),
                  const SizedBox(height: 15),
                  SizedBox(
                    width: double.infinity,
                    height: 50,
                    child: ElevatedButton.icon(
                      onPressed: isScanning ? null : scanUrl,
                      icon: isScanning
                          ? const SizedBox(
                              width: 18,
                              height: 18,
                              child: CircularProgressIndicator(
                                strokeWidth: 2,
                                color: Colors.white,
                              ),
                            )
                          : const Icon(Icons.security),
                      label: Text(
                        isScanning ? 'Scanning...' : 'Scan URL',
                      ),
                      style: ElevatedButton.styleFrom(
                        backgroundColor: const Color(0xFF2457D6),
                        foregroundColor: Colors.white,
                        shape: RoundedRectangleBorder(
                          borderRadius: BorderRadius.circular(12),
                        ),
                      ),
                    ),
                  ),
                  const SizedBox(height: 10),
                  SizedBox(
                    width: double.infinity,
                    height: 48,
                    child: OutlinedButton.icon(
                      onPressed: isScanning ? null : scanClipboardLink,
                      icon: const Icon(Icons.content_paste),
                      label: const Text('Scan Copied Link'),
                    ),
                  ),
                  if (scanResult != null) buildScanDetails(),
                ],
              ),
            ),
            const SizedBox(height: 20),
            Container(
              width: double.infinity,
              padding: const EdgeInsets.all(18),
              decoration: BoxDecoration(
                color: Colors.white,
                borderRadius: BorderRadius.circular(16),
              ),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  const Text(
                    'Security Status',
                    style: TextStyle(
                      fontSize: 18,
                      fontWeight: FontWeight.bold,
                    ),
                  ),
                  const SizedBox(height: 12),
                  Row(
                    children: [
                      Icon(
                        Icons.shield_outlined,
                        color: isScanning
                            ? Colors.grey
                            : statusColorFor(scanResult),
                        size: 30,
                      ),
                      const SizedBox(width: 10),
                      Expanded(
                        child: Text(
                          status,
                          style: const TextStyle(fontSize: 14),
                        ),
                      ),
                    ],
                  ),
                ],
              ),
            ),
            const SizedBox(height: 22),
            const Text(
              'Security Features',
              style: TextStyle(
                fontSize: 19,
                fontWeight: FontWeight.bold,
              ),
            ),
            const SizedBox(height: 14),
            const FeatureCard(
              icon: Icons.language,
              title: 'URL Protection',
              subtitle: 'Check suspicious website links',
            ),
            FeatureCard(
              icon: Icons.notifications_active_outlined,
              title: 'Notification Protection',
              subtitle: 'Detect and scan links found in notifications',
              onTap: () {
                Navigator.push(
                  context,
                  MaterialPageRoute(
                    builder: (context) =>
                        const NotificationLinkProtectionScreen(),
                  ),
                );
              },
            ),
            FeatureCard(
              icon: Icons.apps,
              title: 'Installed App Security',
              subtitle: 'Review apps installed on this device',
              onTap: () {
                Navigator.push(
                  context,
                  MaterialPageRoute(
                    builder: (context) => const InstalledAppsScanner(),
                  ),
                );
              },
            ),
            FeatureCard(
  icon: Icons.shield,
  title: 'Real-Time Protection',
  subtitle: 'Monitor and scan captured notification links',
  onTap: () {
    Navigator.push(
      context,
      MaterialPageRoute(
        builder: (context) => const RealTimeProtectionScreen(),
      ),
    );
  },
),

FeatureCard(
  icon: Icons.dashboard,
  title: 'Security Dashboard',
  subtitle: 'View your security tools and protection status',
  onTap: () {
    Navigator.push(
      context,
      MaterialPageRoute(
        builder: (context) => const SecurityDashboardScreen(),
      ),
    );
  },
),

FeatureCard(
  icon: Icons.settings_suggest,
  title: 'Core System Integration',
  subtitle: 'Check Android security integrations',
  onTap: () {
    Navigator.push(
      context,
      MaterialPageRoute(
        builder: (context) => const CoreSystemIntegrationScreen(),
      ),
    );
  },
),

FeatureCard(
  icon: Icons.qr_code_scanner,
  title: 'QR Scanner',
  subtitle: 'Check links inside QR codes',
  onTap: () {
    Navigator.push(
      context,
      MaterialPageRoute(
        builder: (context) => const QrScannerScreen(),
      ),
    );
  },
),
FeatureCard(
  icon: Icons.security,
  title: 'APK File Scanner',
  subtitle: 'Scan APK files for security risks',
  onTap: () {
    Navigator.push(
      context,
      MaterialPageRoute(
        builder: (context) => const ApkScanner(),
      ),
    );
  },
),

          ],
        ),
      ),
    );
  }
}




class HistoryScreen extends StatelessWidget {
  final List<Map<String, dynamic>> history;
  final Future<void> Function() onClear;

  const HistoryScreen({
    super.key,
    required this.history,
    required this.onClear,
  });

  Color getResultColor(Map<String, dynamic> item) {
    final malicious = item['malicious'];
    final suspicious = item['suspicious'];
    final reputationStatus = item['reputationStatus'];
    final warnings = item['warnings'];

    if (reputationStatus == 'error' ||
        reputationStatus == 'rate_limited') {
      return Colors.grey;
    }

    if (malicious is num && malicious > 0) {
      return Colors.red;
    }

    if (suspicious is num && suspicious > 0) {
      return Colors.orange;
    }

    if (item['status'] == 'warning' ||
        (warnings is List && warnings.isNotEmpty)) {
      return Colors.orange;
    }

    if (reputationStatus == 'checked' &&
        malicious is num &&
        malicious == 0 &&
        suspicious is num &&
        suspicious == 0) {
      return Colors.green;
    }

    return Colors.orange;
  }

  String formatDate(dynamic value) {
    if (value == null) return 'Date unavailable';

    try {
      final date = DateTime.parse(value.toString()).toLocal();
      return '${date.day}/${date.month}/${date.year} '
          '${date.hour.toString().padLeft(2, '0')}:'
          '${date.minute.toString().padLeft(2, '0')}';
    } catch (_) {
      return 'Date unavailable';
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: const Text(
          'Scan History',
          style: TextStyle(fontWeight: FontWeight.bold),
        ),
        backgroundColor: Colors.white,
        actions: [
          if (history.isNotEmpty)
            IconButton(
              tooltip: 'Clear History',
              icon: const Icon(Icons.delete_outline),
              onPressed: onClear,
            ),
        ],
      ),
      body: history.isEmpty
          ? const Center(
              child: Column(
                mainAxisAlignment: MainAxisAlignment.center,
                children: [
                  Icon(
                    Icons.history,
                    size: 65,
                    color: Colors.grey,
                  ),
                  SizedBox(height: 12),
                  Text(
                    'No scan history yet',
                    style: TextStyle(
                      fontSize: 18,
                      fontWeight: FontWeight.bold,
                    ),
                  ),
                  SizedBox(height: 6),
                  Text(
                    'Your scanned URLs will appear here.',
                    style: TextStyle(color: Colors.grey),
                  ),
                ],
              ),
            )
          : ListView.builder(
              padding: const EdgeInsets.all(15),
              itemCount: history.length,
              itemBuilder: (context, index) {
                final item = history[index];
                final color = getResultColor(item);

                return Card(
                  color: Colors.white,
                  elevation: 0,
                  margin: const EdgeInsets.only(bottom: 12),
                  child: ListTile(
                    leading: Icon(
                      Icons.shield,
                      color: color,
                      size: 30,
                    ),
                    title: Text(
                      item['url']?.toString() ?? 'Unknown URL',
                      maxLines: 2,
                      overflow: TextOverflow.ellipsis,
                    ),
                    subtitle: Padding(
                      padding: const EdgeInsets.only(top: 6),
                      child: Text(
                        'Scanned: ${formatDate(item['time'])}\n'
                        'Malicious: ${item['malicious'] ?? 'Unknown'}',
                      ),
                    ),
                    trailing: const Icon(
                      Icons.arrow_forward_ios,
                      size: 15,
                    ),
                    onTap: () {
                      showDialog(
                        context: context,
                        builder: (context) => AlertDialog(
                          title: const Text('Scan Details'),
                          content: SingleChildScrollView(
                            child: Text(
                              'URL: ${item['url']}\n\n'
                              'Result: ${item['message']}\n\n'
                              'Reputation: ${item['reputationStatus']}\n'
                              'Malicious: ${item['malicious'] ?? 'Unknown'}\n'
                              'Suspicious: ${item['suspicious'] ?? 'Unknown'}\n'
                              'Harmless: ${item['harmless'] ?? 'Unknown'}\n\n'
                              'Date: ${formatDate(item['time'])}',
                            ),
                          ),
                          actions: [
                            TextButton(
                              onPressed: () =>
                                  Navigator.pop(context),
                              child: const Text('Close'),
                            ),
                          ],
                        ),
                      );
                    },
                  ),
                );
              },
            ),
    );
  }
}


class FeatureCard extends StatelessWidget {
  final IconData icon;
  final String title;
  final String subtitle;
  final VoidCallback? onTap;

  const FeatureCard({
    super.key,
    required this.icon,
    required this.title,
    required this.subtitle,
    this.onTap,
  });

  @override
  Widget build(BuildContext context) {
    return Card(
      color: Colors.white,
      elevation: 0,
      margin: const EdgeInsets.only(bottom: 12),
      child: ListTile(
        onTap: onTap,
        leading: Icon(
          icon,
          color: const Color(0xFF2457D6),
          size: 28,
        ),
        title: Text(
          title,
          style: const TextStyle(fontWeight: FontWeight.bold),
        ),
        subtitle: Text(subtitle),
        trailing: const Icon(
          Icons.arrow_forward_ios,
          size: 16,
        ),
      ),
    );
  }
}
