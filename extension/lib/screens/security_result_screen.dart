
import 'package:flutter/material.dart';
import '../models/security_result.dart';

class SecurityResultScreen extends StatelessWidget {
  final SecurityResult result;

  const SecurityResultScreen({
    super.key,
    required this.result,
  });

  Color get statusColor {
    switch (result.status) {
      case SecurityStatus.safe:
        return Colors.green;
      case SecurityStatus.suspicious:
        return Colors.orange;
      case SecurityStatus.malicious:
        return Colors.red;
      case SecurityStatus.unknown:
        return Colors.blueGrey;
    }
  }

  IconData get statusIcon {
    switch (result.status) {
      case SecurityStatus.safe:
        return Icons.verified_user;
      case SecurityStatus.suspicious:
        return Icons.warning_amber_rounded;
      case SecurityStatus.malicious:
        return Icons.dangerous;
      case SecurityStatus.unknown:
        return Icons.help_outline;
    }
  }

  String get statusLabel {
    return result.status.name.toUpperCase();
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      backgroundColor: const Color(0xFFF7F9FC),
      appBar: AppBar(
        title: const Text('Security Report'),
        backgroundColor: Colors.white,
        foregroundColor: Colors.black87,
        elevation: 0,
      ),
      body: SafeArea(
        child: ListView(
          padding: const EdgeInsets.all(20),
          children: [
            Center(
              child: Icon(
                statusIcon,
                size: 76,
                color: statusColor,
              ),
            ),
            const SizedBox(height: 16),
            Center(
              child: Text(
                statusLabel,
                style: TextStyle(
                  fontSize: 25,
                  fontWeight: FontWeight.bold,
                  color: statusColor,
                ),
              ),
            ),
            const SizedBox(height: 10),
            Center(
              child: Text(
                result.message,
                textAlign: TextAlign.center,
                style: const TextStyle(fontSize: 15),
              ),
            ),
            const SizedBox(height: 24),
            _infoCard(
              title: 'Scanned URL',
              content: result.target,
              icon: Icons.link,
            ),
            _infoCard(
              title: 'Risk Score',
              content: '${result.riskScore}/100',
              icon: Icons.shield_outlined,
            ),
            _infoCard(
              title: 'Scan Source',
              content: result.source,
              icon: Icons.security,
            ),
            _infoCard(
              title: 'Scan Time',
              content: result.scannedAt.toLocal().toString(),
              icon: Icons.access_time,
            ),
            const SizedBox(height: 16),
            const Text(
              'Security Findings',
              style: TextStyle(
                fontSize: 19,
                fontWeight: FontWeight.bold,
              ),
            ),
            const SizedBox(height: 10),
            if (result.findings.isEmpty)
              const Card(
                child: Padding(
                  padding: EdgeInsets.all(16),
                  child: Text(
                    'No additional findings were reported.',
                  ),
                ),
              )
            else
              ...result.findings.map(
                (finding) => Card(
                  child: ListTile(
                    leading: Icon(
                      Icons.info_outline,
                      color: statusColor,
                    ),
                    title: Text(finding),
                  ),
                ),
              ),
            const SizedBox(height: 20),
            const Text(
              'Note: A SAFE result does not guarantee that a website is completely free from threats.',
              style: TextStyle(
                color: Colors.black54,
                fontSize: 12,
              ),
              textAlign: TextAlign.center,
            ),
          ],
        ),
      ),
    );
  }

  Widget _infoCard({
    required String title,
    required String content,
    required IconData icon,
  }) {
    return Card(
      margin: const EdgeInsets.only(bottom: 12),
      child: ListTile(
        leading: Icon(icon, color: Colors.blueGrey),
        title: Text(
          title,
          style: const TextStyle(
            fontWeight: FontWeight.w600,
          ),
        ),
        subtitle: SelectableText(content),
      ),
    );
  }
}
