
import 'package:flutter/material.dart';

class SecurityDashboardScreen extends StatelessWidget {
  const SecurityDashboardScreen({super.key});

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      backgroundColor: Colors.white,
      appBar: AppBar(
        title: const Text('Security Dashboard'),
        backgroundColor: Colors.white,
        foregroundColor: Colors.black,
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          const Text(
            'Chrome Security Guard',
            style: TextStyle(fontSize: 22, fontWeight: FontWeight.bold),
          ),
          const SizedBox(height: 8),
          const Text('Your security tools at a glance.'),
          const SizedBox(height: 20),
          _dashboardCard(
            icon: Icons.link,
            title: 'URL Protection',
            subtitle: 'Scan suspicious website links.',
            color: Colors.blue,
          ),
          _dashboardCard(
            icon: Icons.qr_code_scanner,
            title: 'QR Protection',
            subtitle: 'Scan QR codes before opening links.',
            color: Colors.purple,
          ),
          _dashboardCard(
            icon: Icons.apps,
            title: 'Application Security',
            subtitle: 'Review installed applications.',
            color: Colors.orange,
          ),
          _dashboardCard(
            icon: Icons.notifications_active,
            title: 'Notification Protection',
            subtitle: 'Review links captured from notifications.',
            color: Colors.green,
          ),
          const SizedBox(height: 16),
          Card(
            child: Padding(
              padding: const EdgeInsets.all(16),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: const [
                  Text(
                    'Security Reminder',
                    style: TextStyle(
                      fontSize: 18,
                      fontWeight: FontWeight.bold,
                    ),
                  ),
                  SizedBox(height: 8),
                  Text(
                    'Scan unfamiliar links before opening them. '
                    'A clean scan is not a guarantee that a website is safe.',
                  ),
                ],
              ),
            ),
          ),
        ],
      ),
    );
  }

  Widget _dashboardCard({
    required IconData icon,
    required String title,
    required String subtitle,
    required Color color,
  }) {
    return Card(
      margin: const EdgeInsets.only(bottom: 12),
      child: ListTile(
        leading: CircleAvatar(
          backgroundColor: color.withValues(alpha: 0.12),
          child: Icon(icon, color: color),
        ),
        title: Text(
          title,
          style: const TextStyle(fontWeight: FontWeight.bold),
        ),
        subtitle: Text(subtitle),
        trailing: const Icon(Icons.check_circle_outline),
      ),
    );
  }
}
