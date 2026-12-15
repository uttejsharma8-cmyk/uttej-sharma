enum SecurityStatus {
  safe,
  suspicious,
  malicious,
  unknown,
}

class SecurityResult {
  final Map<String, dynamic> backendData;
  final String target;
  final SecurityStatus status;
  final int riskScore;
  final String message;
  final List<String> findings;
  final String source;
  final DateTime scannedAt;

  const SecurityResult({
    required this.backendData,
    required this.target,
    required this.status,
    required this.riskScore,
    required this.message,
    this.findings = const [],
    this.source = 'Chrome Security Guard',
    required this.scannedAt,
  });

  Map<String, dynamic> toJson() {
    return {
      'target': target,
      'status': status.name.toUpperCase(),
      'risk_score': riskScore,
      'message': message,
      'findings': findings,
      'source': source,
      'scanned_at': scannedAt.toIso8601String(),
    };
  }

  factory SecurityResult.fromJson(Map<String, dynamic> json) {
    final rawStatus =
        (json['status'] ?? 'UNKNOWN').toString().toLowerCase();

    final status = SecurityStatus.values.firstWhere(
      (value) => value.name == rawStatus,
      orElse: () => SecurityStatus.unknown,
    );

    final rawFindings = json['findings'];

    return SecurityResult(
      target: (json['target'] ?? json['url'] ?? '').toString(),
      status: status,
      riskScore: _safeScore(json['risk_score']),
      message: (json['message'] ?? 'Verification unavailable').toString(),
      findings: rawFindings is List
          ? rawFindings.map((item) => item.toString()).toList()
          : const [],
      source: (json['source'] ?? 'Chrome Security Guard').toString(),
      backendData: Map<String, dynamic>.from(json),
      scannedAt: DateTime.tryParse(
            (json['scanned_at'] ?? '').toString(),
          ) ??
          DateTime.now(),
    );
  }

  static int _safeScore(dynamic value) {
    final score = int.tryParse(value.toString()) ?? 0;
    return score.clamp(0, 100);
  }
}