
import 'package:flutter/material.dart';
import 'package:mobile_scanner/mobile_scanner.dart';
import 'url_scanner.dart';

class QrScannerScreen extends StatefulWidget {
  const QrScannerScreen({super.key});

  @override
  State<QrScannerScreen> createState() => _QrScannerScreenState();
}

class _QrScannerScreenState extends State<QrScannerScreen> {
  final MobileScannerController controller =
      MobileScannerController(detectionSpeed: DetectionSpeed.noDuplicates);

  bool hasScanned = false;
  bool isChecking = false;
  String? scannedUrl;
  Map<String, dynamic>? scanResult;
  String message = 'Point your camera at a QR code containing a URL.';

  @override
  void dispose() {
    controller.dispose();
    super.dispose();
  }

  Future<void> onDetect(BarcodeCapture capture) async {
    if (hasScanned || isChecking) return;

    final String? value = capture.barcodes.firstOrNull?.rawValue;

    if (value == null || value.trim().isEmpty) return;

    final Uri? uri = Uri.tryParse(value.trim());

    if (uri == null ||
        (uri.scheme != 'http' && uri.scheme != 'https') ||
        uri.host.isEmpty) {
      setState(() {
        hasScanned = true;
        message = 'This QR code does not contain a valid web URL.';
      });
      await controller.stop();
      return;
    }

    setState(() {
      hasScanned = true;
      isChecking = true;
      scannedUrl = value.trim();
      message = 'Checking this link for security threats...';
    });

    await controller.stop();

    final result = await UrlScanner.scanUrl(value.trim());

    if (!mounted) return;

    setState(() {
      scanResult = result;
      isChecking = false;
      message = 'Security scan completed.';
    });
  }

  String get verdict {
    if (scanResult == null) return 'NOT SCANNED';

    final result = scanResult!;
    final malicious = int.tryParse('${result['malicious'] ?? 0}') ?? 0;
    final suspicious = int.tryParse('${result['suspicious'] ?? 0}') ?? 0;
    final reputation = result['reputation'];
    final reputationStatus = reputation is Map
        ? reputation['status']?.toString()
        : null;
    final warnings = result['warnings'];

    if (malicious > 0) return 'MALICIOUS';
    if (suspicious > 0) return 'SUSPICIOUS';
    if (warnings is List && warnings.isNotEmpty) return 'SUSPICIOUS';

    if (reputationStatus == 'checked') return 'SAFE';

    return 'UNKNOWN / UNVERIFIED';
  }

  Color get verdictColor {
    switch (verdict) {
      case 'SAFE':
        return Colors.green;
      case 'MALICIOUS':
        return Colors.red;
      case 'SUSPICIOUS':
        return Colors.orange;
      default:
        return Colors.blueGrey;
    }
  }

  Future<void> scanAgain() async {
    setState(() {
      hasScanned = false;
      isChecking = false;
      scannedUrl = null;
      scanResult = null;
      message = 'Point your camera at a QR code containing a URL.';
    });

    await controller.start();
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: const Text('QR Code Protection'),
        backgroundColor: Colors.white,
        foregroundColor: Colors.black,
        elevation: 1,
      ),
      backgroundColor: Colors.white,
      body: SingleChildScrollView(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Container(
              height: 300,
              clipBehavior: Clip.antiAlias,
              decoration: BoxDecoration(
                borderRadius: BorderRadius.circular(16),
                border: Border.all(color: Colors.blueGrey.shade200),
              ),
              child: hasScanned
                  ? const Center(
                      child: Icon(
                        Icons.qr_code_scanner,
                        size: 70,
                        color: Colors.blueGrey,
                      ),
                    )
                  : MobileScanner(
                      controller: controller,
                      onDetect: onDetect,
                    ),
            ),
            const SizedBox(height: 16),
            Text(
              message,
              textAlign: TextAlign.center,
              style: const TextStyle(fontSize: 15),
            ),
            if (scannedUrl != null) ...[
              const SizedBox(height: 16),
              const Text(
                'Scanned URL',
                style: TextStyle(fontWeight: FontWeight.bold),
              ),
              const SizedBox(height: 6),
              SelectableText(scannedUrl!),
            ],
            if (isChecking) ...[
              const SizedBox(height: 20),
              const Center(child: CircularProgressIndicator()),
            ],
            if (scanResult != null) ...[
              const SizedBox(height: 20),
              Card(
                color: verdictColor.withValues(alpha: 0.10),
                child: Padding(
                  padding: const EdgeInsets.all(16),
                  child: Column(
                    children: [
                      Text(
                        verdict,
                        style: TextStyle(
                          color: verdictColor,
                          fontSize: 22,
                          fontWeight: FontWeight.bold,
                        ),
                      ),
                      const SizedBox(height: 8),
                      Text(
                        'Malicious: ${scanResult!['malicious'] ?? 'Unknown'}',
                      ),
                      Text(
                        'Suspicious: ${scanResult!['suspicious'] ?? 'Unknown'}',
                      ),
                      Text(
                        'Harmless: ${scanResult!['harmless'] ?? 'Unknown'}',
                      ),
                    ],
                  ),
                ),
              ),
              const Text(
                'A clean scan does not guarantee that a link is completely safe.',
                textAlign: TextAlign.center,
                style: TextStyle(color: Colors.blueGrey, fontSize: 12),
              ),
            ],
            const SizedBox(height: 20),
            ElevatedButton.icon(
              onPressed: scanAgain,
              icon: const Icon(Icons.refresh),
              label: const Text('Scan Another QR Code'),
            ),
          ],
        ),
      ),
    );
  }
}
