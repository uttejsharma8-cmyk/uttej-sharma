
import 'package:flutter/material.dart';
import 'package:file_picker/file_picker.dart';
import 'services/apk_security_service.dart';

class ApkScanner extends StatefulWidget {
  const ApkScanner({super.key});

  @override
  State<ApkScanner> createState() => _ApkScannerState();
}

class _ApkScannerState extends State<ApkScanner> {
  String fileName = 'No APK selected';
  String fileSize = '';
  String fileHash = '';
  String status = 'Waiting for APK';
  String message = 'Select an APK to begin security scanning.';
  bool isLoading = false;

  Color get statusColor {
    final value = status.toUpperCase();

    if (value.contains('MALICIOUS')) return Colors.red;
    if (value.contains('SUSPICIOUS')) return Colors.orange;
    if (value.contains('SAFE')) return Colors.green;
    return Colors.blueGrey;
  }

  Future<void> selectAndScanApk() async {
    try {
      final result = await FilePicker.platform.pickFiles(
        type: FileType.custom,
        allowedExtensions: ['apk'],
      );

      if (result == null || result.files.single.path == null) {
        return;
      }

      final selected = result.files.single;

      setState(() {
        isLoading = true;
        fileName = selected.name;
        fileSize =
            '${(selected.size / (1024 * 1024)).toStringAsFixed(2)} MB';
        fileHash = '';
        status = 'SCANNING';
        message = 'Calculating SHA-256 and checking reputation...';
      });

      final response =
          await ApkSecurityService.scanApk(selected.path!);

      if (!mounted) return;

      final verdict =
          (response['verdict'] ?? 'unknown').toString().toUpperCase();

      setState(() {
        fileHash = (response['sha256'] ?? '').toString();
        status = verdict;
        message = (response['message'] ??
                response['reputation']?['message'] ??
                'Verification completed. Review the result carefully.')
            .toString();
        isLoading = false;
      });
    } catch (e) {
      if (!mounted) return;

      setState(() {
        status = 'UNKNOWN';
        message = 'APK scanning could not be completed.';
        isLoading = false;
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      backgroundColor: Colors.white,
      appBar: AppBar(
        title: const Text('APK File Scanner'),
        backgroundColor: Colors.white,
        foregroundColor: Colors.black,
        elevation: 1,
      ),
      body: Padding(
        padding: const EdgeInsets.all(20),
        child: ListView(
          children: [
            const Icon(
              Icons.android,
              size: 75,
              color: Colors.green,
            ),
            const SizedBox(height: 15),
            const Center(
              child: Text(
                'APK Security Scanner',
                style: TextStyle(
                  fontSize: 22,
                  fontWeight: FontWeight.bold,
                ),
              ),
            ),
            const SizedBox(height: 25),
            ElevatedButton.icon(
              onPressed: isLoading ? null : selectAndScanApk,
              icon: const Icon(Icons.folder_open),
              label: const Text('Select APK File'),
            ),
            const SizedBox(height: 25),
            const Text(
              'File Information',
              style: TextStyle(fontSize: 18, fontWeight: FontWeight.bold),
            ),
            const SizedBox(height: 12),
            Text('File name: $fileName'),
            const SizedBox(height: 8),
            Text('File size: $fileSize'),
            const SizedBox(height: 20),
            const Text(
              'SHA-256 Hash',
              style: TextStyle(fontWeight: FontWeight.bold),
            ),
            const SizedBox(height: 8),
            SelectableText(
              fileHash.isEmpty ? 'Not available' : fileHash,
            ),
            const SizedBox(height: 20),
            const Text(
              'Security Status',
              style: TextStyle(fontWeight: FontWeight.bold),
            ),
            const SizedBox(height: 8),
            Text(
              status,
              style: TextStyle(
                color: statusColor,
                fontSize: 18,
                fontWeight: FontWeight.bold,
              ),
            ),
            const SizedBox(height: 10),
            Text(message),
            if (isLoading) ...[
              const SizedBox(height: 15),
              const Center(child: CircularProgressIndicator()),
            ],
            const SizedBox(height: 20),
            const Text(
              'A clean reputation result does not guarantee that an APK '
              'is safe. Unknown means the file could not be verified.',
              style: TextStyle(color: Colors.grey),
            ),
          ],
        ),
      ),
    );
  }
}
