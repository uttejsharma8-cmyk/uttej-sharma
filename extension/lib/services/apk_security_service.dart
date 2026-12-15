
import 'dart:convert';
import 'dart:io';

import 'package:crypto/crypto.dart';
import 'package:http/http.dart' as http;

import '../url_scanner.dart';

class ApkSecurityService {
  static Future<Map<String, dynamic>> scanApk(String filePath) async {
    final file = File(filePath);

    if (!await file.exists()) {
      return {
        'status': 'error',
        'verdict': 'unknown',
        'message': 'The selected APK file could not be found.',
      };
    }

    if (!filePath.toLowerCase().endsWith('.apk')) {
      return {
        'status': 'error',
        'verdict': 'unknown',
        'message': 'Please select an APK file.',
      };
    }

    try {
      final hash = await _calculateSha256(file);

      final uri = Uri.parse(
        '${UrlScanner.backendUrl}/analyze-apk',
      );

      final response = await http
          .post(
            uri,
            headers: {'Content-Type': 'application/json'},
            body: jsonEncode({'sha256': hash}),
          )
          .timeout(const Duration(seconds: 25));

      final data = jsonDecode(response.body);

      if (data is! Map) {
        throw const FormatException('Invalid backend response.');
      }

      final result = Map<String, dynamic>.from(data);
      result['sha256'] = hash;
      result['file_name'] = file.uri.pathSegments.last;

      if (response.statusCode < 200 || response.statusCode >= 300) {
        result['verdict'] = 'unknown';
        result['message'] ??= 'The APK could not be verified.';
      }

      return result;
    } on FormatException {
      return {
        'status': 'error',
        'verdict': 'unknown',
        'message': 'The security server returned an invalid response.',
      };
    } on SocketException {
      return {
        'status': 'error',
        'verdict': 'unknown',
        'message': 'Cannot connect to the security server.',
      };
    } on HttpException {
      return {
        'status': 'error',
        'verdict': 'unknown',
        'message': 'APK scanning failed due to a network error.',
      };
    } catch (e) {
      return {
        'status': 'error',
        'verdict': 'unknown',
        'message': 'APK scan could not be completed.',
      };
    }
  }

  static Future<String> _calculateSha256(File file) async {
    final digest = await sha256.bind(file.openRead()).first;
    return digest.toString();
  }
}
