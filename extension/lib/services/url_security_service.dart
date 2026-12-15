
import 'dart:async';

import 'package:flutter/foundation.dart';

import '../models/security_result.dart';
import '../url_scanner.dart';

class UrlSecurityService {
  static Future<SecurityResult> scan(String input) async {
    final normalizedUrl = input.trim();
    final scannedAt = DateTime.now();

    if (normalizedUrl.isEmpty) {
      return _result(
        normalizedUrl,
        SecurityStatus.unknown,
        0,
        'Please enter a URL to scan.',
        scannedAt,
      );
    }

    final uri = Uri.tryParse(
      normalizedUrl.contains('://')
          ? normalizedUrl
          : 'https://$normalizedUrl',
    );

    if (uri == null ||
        uri.host.isEmpty ||
        !['http', 'https'].contains(uri.scheme)) {
      return _result(
        normalizedUrl,
        SecurityStatus.unknown,
        0,
        'Invalid URL. Please enter a valid website address.',
        scannedAt,
      );
    }

    final url = uri.toString();
    final findings = <String>[];

    if (uri.scheme != 'https') {
      findings.add('This website does not use HTTPS.');
    }

    if (uri.userInfo.isNotEmpty) {
      findings.add('The URL contains unusual login information.');
    }

    if (uri.host.startsWith('xn--') || uri.host.contains('.xn--')) {
      findings.add('The domain contains encoded characters.');
    }

    try {
      final backendResult = await UrlScanner.scanUrl(url)
          .timeout(const Duration(seconds: 25));

      final backendStatus =
          (backendResult['status'] ?? '').toString().toLowerCase();

      if (backendStatus == 'error') {
        return SecurityResult(
          target: url,
          status: SecurityStatus.unknown,
          riskScore: 0,
          message: (backendResult['message'] ??
                  'The security server could not verify this URL.')
              .toString(),
          findings: findings,
          source: 'Local checks; backend unavailable',
          backendData: backendResult,
          scannedAt: scannedAt,
        );
      }

      final rawWarnings = backendResult['warnings'];
      if (rawWarnings is List) {
        findings.addAll(rawWarnings.map((item) => item.toString()));
      }

      final reputation = backendResult['reputation'];
      final reputationMap = reputation is Map
          ? Map<String, dynamic>.from(reputation)
          : <String, dynamic>{};

      final malicious = int.tryParse(
            (reputationMap['malicious'] ?? 0).toString(),
          ) ??
          0;

      final suspicious = int.tryParse(
            (reputationMap['suspicious'] ?? 0).toString(),
          ) ??
          0;

      SecurityStatus status;

      if (backendStatus == 'malicious' || malicious > 0) {
        status = SecurityStatus.malicious;
      } else if (backendStatus == 'warning' ||
          backendStatus == 'suspicious' ||
          suspicious > 0 ||
          findings.isNotEmpty) {
        status = SecurityStatus.suspicious;
      } else if (backendStatus == 'checked' ||
          backendStatus == 'clean' ||
          backendStatus == 'safe') {
        status = SecurityStatus.safe;
      } else {
        status = SecurityStatus.unknown;
      }

      int riskScore = 0;

      switch (status) {
        case SecurityStatus.malicious:
          riskScore = 100;
          break;
        case SecurityStatus.suspicious:
          riskScore = 60;
          break;
        case SecurityStatus.safe:
          riskScore = 0;
          break;
        case SecurityStatus.unknown:
          riskScore = 0;
          break;
      }

      return SecurityResult(
        target: url,
        status: status,
        riskScore: riskScore,
        message: _message(status),
        findings: findings,
        source: 'Local checks + backend reputation',
        backendData: backendResult,
        scannedAt: scannedAt,
      );
    } on TimeoutException {
      return _result(
        url,
        SecurityStatus.unknown,
        0,
        'The security server took too long to respond.',
        scannedAt,
      );
    } catch (e) {
      debugPrint('URL scan error: $e');
      return _result(
        url,
        SecurityStatus.unknown,
        0,
        'Could not complete the security scan. Please try again.',
        scannedAt,
      );
    }
  }

  static String _message(SecurityStatus status) {
    switch (status) {
      case SecurityStatus.safe:
        return 'No known threats were reported. Stay cautious.';
      case SecurityStatus.suspicious:
        return 'This URL requires further verification.';
      case SecurityStatus.malicious:
        return 'Malicious activity was reported. Avoid opening this URL.';
      case SecurityStatus.unknown:
        return 'The security status could not be verified.';
    }
  }

  static SecurityResult _result(
    String target,
    SecurityStatus status,
    int score,
    String message,
    DateTime scannedAt,
  ) {
    return SecurityResult(
      target: target,
      status: status,
      riskScore: score,
      message: message,
      findings: const [],
      source: 'Chrome Security Guard',
      backendData: <String, dynamic>{},
      scannedAt: scannedAt,
    );
  }
}
