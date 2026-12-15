import 'dart:async';
import 'dart:convert';
import 'package:http/http.dart' as http;

class UrlScanner {
  // Backend address, set at build time so no address is hard-coded.
  // The default below only works in the Android emulator.
  static const String backendUrl = String.fromEnvironment(
    'BACKEND_URL',
    defaultValue: 'http://10.0.2.2:5000',
  );

  static Map<String, dynamic> _error(String message) =>
      {'status': 'error', 'message': message};

  static Future<Map<String, dynamic>> scanUrl(String url) async {
    try {
      final uri = Uri.parse(backendUrl).replace(
        path: '/check',
        queryParameters: {'url': url},
      );

      final response = await http
          .get(uri)
          .timeout(const Duration(seconds: 20));

      dynamic data;
      try {
        data = jsonDecode(response.body);
      } catch (_) {
        data = null;
      }

      if (response.statusCode < 200 || response.statusCode >= 300) {
        final serverMessage = data is Map
            ? (data['message'] ?? data['error'])?.toString()
            : null;
        return _error(
          serverMessage ??
              'The security server returned an error '
                  '(HTTP ${response.statusCode}).',
        );
      }

      if (data is Map<String, dynamic>) {
        return data;
      }

      return _error('Unexpected response from the server.');
    } on TimeoutException {
      return _error('The security server took too long to respond.');
    } catch (e) {
      return _error('Could not connect to the security server.');
    }
  }
}