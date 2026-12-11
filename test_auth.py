import os
import tempfile
import unittest

_fd, _database_path = tempfile.mkstemp(suffix='.sqlite')
os.close(_fd)
os.environ['DATABASE_PATH'] = _database_path
os.environ['APP_ENV'] = 'development'
os.environ['INITIAL_ADMIN_USERNAME'] = 'test-admin'
os.environ['INITIAL_ADMIN_PASSWORD'] = 'TestAdmin!Password123'

import app as app_module
from werkzeug.security import generate_password_hash

for _twilio_setting in (
    'TWILIO_ACCOUNT_SID',
    'TWILIO_AUTH_TOKEN',
    'TWILIO_PHONE_NUMBER',
    'TWILIO_WHATSAPP_FROM',
):
    os.environ[_twilio_setting] = ''


def csrf_for(client, path='/login'):
    client.get(path)
    with client.session_transaction() as session:
        return session['_csrf_token']


def sign_in(client, username, password):
    return client.post('/login', data={
        'csrf_token': csrf_for(client),
        'username': username,
        'password': password,
    })


class AuthenticationTests(unittest.TestCase):
    def setUp(self):
        app_module.app.config['TESTING'] = True
        self.client = app_module.app.test_client()
        connection = app_module.get_db_connection()
        connection.execute("DELETE FROM users WHERE role != 'admin'")
        connection.execute("DELETE FROM login_attempts")
        connection.execute("DELETE FROM notifications")
        connection.execute("DELETE FROM subject_marks_records")
        connection.execute("DELETE FROM subject_attendance_records")
        connection.execute("DELETE FROM attendance_records")
        connection.execute("DELETE FROM students")
        connection.commit()
        self.admin = connection.execute(
            "SELECT id, username FROM users WHERE role = 'admin' LIMIT 1"
        ).fetchone()
        connection.close()
        with self.client.session_transaction() as session:
            session.clear()

    def add_student(self, usn, name):
        connection = app_module.get_db_connection()
        cursor = connection.execute(
            "INSERT INTO students "
            "(usn, name, attendance, marks, marks_assessed, status, parent_phone) "
            "VALUES (?, ?, NULL, NULL, 0, 'PENDING', '')",
            (usn, name)
        )
        student_id = cursor.lastrowid
        connection.commit()
        connection.close()
        return student_id

    def add_user(self, username, password, role, student_id=None):
        connection = app_module.get_db_connection()
        connection.execute(
            "INSERT INTO users (username, password_hash, role, student_id) VALUES (?, ?, ?, ?)",
            (username, generate_password_hash(password), role, student_id)
        )
        connection.commit()
        connection.close()

    def test_staff_routes_require_sign_in(self):
        for path in ('/', '/attendance', '/marks', '/report', '/export', '/admin/accounts'):
            response = self.client.get(path)
            self.assertEqual(response.status_code, 302, path)
            self.assertIn('/login', response.location)

    def test_login_requires_csrf_and_authenticates_admin(self):
        rejected = self.client.post('/login', data={
            'username': self.admin['username'],
            'password': 'TestAdmin!Password123',
        })
        self.assertEqual(rejected.status_code, 400)

        response = sign_in(self.client, self.admin['username'], 'TestAdmin!Password123')
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.location, '/')

    def test_student_sees_only_their_own_records(self):
        own_id = self.add_student('STU-001', 'Own Student')
        other_id = self.add_student('STU-002', 'Other Student')
        self.add_user('STU-001', 'Student!OwnPassword123', 'student', own_id)
        connection = app_module.get_db_connection()
        connection.execute(
            "INSERT INTO subject_attendance_records "
            "(student_id, attendance_date, subject, session_name, attended) "
            "VALUES (?, '2026-12-01', 'Math', 'Period 1', 1)",
            (own_id,)
        )
        connection.execute(
            "INSERT INTO subject_attendance_records "
            "(student_id, attendance_date, subject, session_name, attended) "
            "VALUES (?, '2026-12-01', 'SecretSubject', 'Period 1', 0)",
            (other_id,)
        )
        connection.execute(
            "INSERT INTO subject_marks_records (student_id, subject, exam_type, marks) "
            "VALUES (?, 'Math', 'Internal Exam', 88)",
            (own_id,)
        )
        connection.execute(
            "INSERT INTO subject_marks_records (student_id, subject, exam_type, marks) "
            "VALUES (?, 'SecretSubject', 'Semester Exam', 11)",
            (other_id,)
        )
        connection.commit()
        connection.close()

        response = sign_in(self.client, 'STU-001', 'Student!OwnPassword123')
        self.assertEqual(response.status_code, 302)
        self.assertIn('/my-record', response.location)
        record = self.client.get('/my-record')
        self.assertEqual(record.status_code, 200)
        self.assertIn(b'Own Student', record.data)
        self.assertIn(b'88.0/100', record.data)
        self.assertIn(b'Period 1', record.data)
        self.assertNotIn(b'Other Student', record.data)
        self.assertNotIn(b'SecretSubject', record.data)
        self.assertEqual(self.client.get('/report').location, '/my-record')

    def test_staff_cannot_manage_accounts_or_delete_students(self):
        student_id = self.add_student('STAFF-001', 'Protected Student')
        self.add_user('teacher', 'Teacher!Password123', 'staff')
        self.assertEqual(sign_in(self.client, 'teacher', 'Teacher!Password123').status_code, 302)
        token = csrf_for(self.client, '/report')
        denied = self.client.post(
            f'/delete/{student_id}',
            data={'csrf_token': token},
            headers={'X-Requested-With': 'XMLHttpRequest'}
        )
        self.assertEqual(denied.status_code, 403)
        denied_account_delete = self.client.post(
            f'/admin/accounts/students/{student_id}/delete',
            data={'csrf_token': token}
        )
        self.assertEqual(denied_account_delete.status_code, 403)
        self.assertEqual(self.client.get('/admin/accounts').status_code, 403)

    def test_admin_pages_render_and_can_manage_accounts(self):
        student_id = self.add_student('PORTAL-001', 'Portal Student')
        self.assertEqual(sign_in(self.client, self.admin['username'], 'TestAdmin!Password123').status_code, 302)
        for path in (
            '/',
            '/attendance',
            '/marks',
            '/report',
            f'/student/{student_id}',
            f'/edit/{student_id}',
            '/admin/accounts',
            '/change-password',
        ):
            self.assertEqual(self.client.get(path).status_code, 200, path)

        dashboard = self.client.get('/')
        self.assertIn(b'href="/marks"', dashboard.data)
        self.assertIn(b'Open the subject marks sheet', dashboard.data)
        self.assertIn(b'Average attendance', dashboard.data)
        self.assertIn(b'Student reports', dashboard.data)

        profile = self.client.get(f'/student/{student_id}')
        self.assertIn(b'Attendance by subject', profile.data)
        self.assertIn(b'Recent attendance', profile.data)
        self.assertIn(b'Parent details', profile.data)

        accounts_page = self.client.get('/admin/accounts')
        self.assertIn(b'id="student-search"', accounts_page.data)
        self.assertIn(b'id="student-account-table-search"', accounts_page.data)
        self.assertIn(b'data-student-id="', accounts_page.data)

        token = csrf_for(self.client, '/admin/accounts')
        created = self.client.post('/admin/accounts', data={
            'csrf_token': token,
            'account_type': 'staff',
            'username': 'teacher-one',
            'password': 'Teacher!LongPassword123',
        })
        self.assertEqual(created.status_code, 302)
        connection = app_module.get_db_connection()
        account = connection.execute(
            "SELECT role, password_hash FROM users WHERE username = 'teacher-one'"
        ).fetchone()
        connection.close()
        self.assertEqual(account['role'], 'staff')
        self.assertNotEqual(account['password_hash'], 'Teacher!LongPassword123')

    def test_password_minimum_is_six_characters(self):
        student_id = self.add_student('MIN-001', 'Minimum Password Student')
        sign_in(self.client, self.admin['username'], 'TestAdmin!Password123')
        token = csrf_for(self.client, '/admin/accounts')

        created = self.client.post('/admin/accounts', data={
            'csrf_token': token,
            'account_type': 'student',
            'student_id': str(student_id),
            'password': 'Ab12!x',
        })
        self.assertEqual(created.status_code, 302)

        rejected = self.client.post('/admin/accounts', data={
            'csrf_token': csrf_for(self.client, '/admin/accounts'),
            'account_type': 'staff',
            'username': 'short-pass',
            'password': '12345',
        })
        self.assertEqual(rejected.status_code, 302)
        connection = app_module.get_db_connection()
        account = connection.execute(
            "SELECT password_hash FROM users WHERE student_id = ?",
            (student_id,)
        ).fetchone()
        rejected_account = connection.execute(
            "SELECT id FROM users WHERE username = 'short-pass'"
        ).fetchone()
        connection.close()
        self.assertIsNotNone(account)
        self.assertIsNone(rejected_account)

    def test_admin_can_delete_student_login_without_deleting_records(self):
        student_id = self.add_student('LOGIN-001', 'Login Student')
        self.add_user('LOGIN-001', 'Student!Password123', 'student', student_id)
        connection = app_module.get_db_connection()
        connection.execute(
            "INSERT INTO subject_marks_records (student_id, subject, exam_type, marks) "
            "VALUES (?, 'Math', 'Internal Exam', 82)",
            (student_id,)
        )
        connection.commit()
        connection.close()

        sign_in(self.client, self.admin['username'], 'TestAdmin!Password123')
        token = csrf_for(self.client, '/admin/accounts')
        response = self.client.post(
            f'/admin/accounts/students/{student_id}/login/delete',
            data={'csrf_token': token}
        )
        self.assertEqual(response.status_code, 302)

        connection = app_module.get_db_connection()
        self.assertIsNone(connection.execute(
            "SELECT id FROM users WHERE student_id = ?",
            (student_id,)
        ).fetchone())
        self.assertIsNotNone(connection.execute(
            "SELECT id FROM students WHERE id = ?",
            (student_id,)
        ).fetchone())
        self.assertEqual(connection.execute(
            "SELECT marks FROM subject_marks_records WHERE student_id = ?",
            (student_id,)
        ).fetchone()['marks'], 82)
        connection.close()

    def test_admin_can_delete_staff_and_full_student_record_from_accounts(self):
        student_id = self.add_student('DELETE-001', 'Delete Student')
        self.add_user('teacher-delete', 'Teacher!Password123', 'staff')
        connection = app_module.get_db_connection()
        connection.execute(
            "INSERT INTO users (username, password_hash, role, student_id) "
            "VALUES (?, ?, 'student', ?)",
            ('DELETE-001', generate_password_hash('Student!Password123'), student_id)
        )
        connection.execute(
            "INSERT INTO subject_marks_records (student_id, subject, exam_type, marks) "
            "VALUES (?, 'Math', 'Internal Exam', 70)",
            (student_id,)
        )
        connection.execute(
            "INSERT INTO subject_attendance_records "
            "(student_id, attendance_date, subject, session_name, attended) "
            "VALUES (?, '2026-12-01', 'Math', 'Period 1', 1)",
            (student_id,)
        )
        connection.execute(
            "INSERT INTO attendance_records (student_id, attendance_date, attended) "
            "VALUES (?, '2026-12-01', 1)",
            (student_id,)
        )
        connection.execute(
            "INSERT INTO notifications (student_id, phone, message) VALUES (?, '+15555550123', 'Alert')",
            (student_id,)
        )
        staff_id = connection.execute(
            "SELECT id FROM users WHERE username = 'teacher-delete'"
        ).fetchone()['id']
        connection.commit()
        connection.close()

        self.assertEqual(sign_in(self.client, self.admin['username'], 'TestAdmin!Password123').status_code, 302)
        accounts_page = self.client.get('/admin/accounts')
        self.assertIn(b'Delete staff', accounts_page.data)
        self.assertIn(b'Delete student', accounts_page.data)
        token = csrf_for(self.client, '/admin/accounts')
        staff_delete = self.client.post(
            f'/admin/accounts/{staff_id}/delete',
            data={'csrf_token': token}
        )
        student_delete = self.client.post(
            f'/admin/accounts/students/{student_id}/delete',
            data={'csrf_token': token}
        )
        self.assertEqual(staff_delete.status_code, 302)
        self.assertEqual(student_delete.status_code, 302)

        connection = app_module.get_db_connection()
        self.assertIsNone(connection.execute(
            "SELECT id FROM users WHERE username = 'teacher-delete'"
        ).fetchone())
        self.assertIsNone(connection.execute(
            "SELECT id FROM users WHERE student_id = ?",
            (student_id,)
        ).fetchone())
        self.assertIsNone(connection.execute(
            "SELECT id FROM students WHERE id = ?",
            (student_id,)
        ).fetchone())
        self.assertEqual(connection.execute(
            "SELECT COUNT(*) FROM subject_marks_records WHERE student_id = ?",
            (student_id,)
        ).fetchone()[0], 0)
        self.assertEqual(connection.execute(
            "SELECT COUNT(*) FROM notifications WHERE student_id = ?",
            (student_id,)
        ).fetchone()[0], 0)
        self.assertEqual(connection.execute(
            "SELECT COUNT(*) FROM subject_attendance_records WHERE student_id = ?",
            (student_id,)
        ).fetchone()[0], 0)
        self.assertEqual(connection.execute(
            "SELECT COUNT(*) FROM attendance_records WHERE student_id = ?",
            (student_id,)
        ).fetchone()[0], 0)
        connection.close()

    def test_attendance_supports_multiple_sessions_per_subject_and_day(self):
        student_id = self.add_student('MULTI-001', 'Session Student')
        self.assertEqual(sign_in(self.client, self.admin['username'], 'TestAdmin!Password123').status_code, 302)
        today = app_module.date.today().isoformat()
        for session_name, mark in (('Period 1', 'present'), ('Period 2', 'absent')):
            token = csrf_for(self.client, '/attendance')
            response = self.client.post('/attendance', data={
                'csrf_token': token,
                'date': today,
                'subject': 'Math',
                'session_name': session_name,
                f'attendance_{student_id}': mark,
            })
            self.assertEqual(response.status_code, 302)

        connection = app_module.get_db_connection()
        records = connection.execute(
            "SELECT session_name, attended FROM subject_attendance_records "
            "WHERE student_id = ? AND attendance_date = ? ORDER BY session_name",
            (student_id, today)
        ).fetchall()
        student = connection.execute(
            "SELECT attendance, status FROM students WHERE id = ?",
            (student_id,)
        ).fetchone()
        connection.close()
        self.assertEqual([(row['session_name'], row['attended']) for row in records], [
            ('Period 1', 1),
            ('Period 2', 0),
        ])
        self.assertEqual(student['attendance'], 50.0)
        self.assertEqual(student['status'], 'PENDING')

    def test_student_names_are_alphabetical_in_report_and_attendance_register(self):
        self.add_student('Z-001', 'Zebra Student')
        self.add_student('A-001', 'alice Student')
        self.add_student('B-001', 'Bob Student')
        self.assertEqual(sign_in(self.client, self.admin['username'], 'TestAdmin!Password123').status_code, 302)

        report = self.client.get('/report')
        register = self.client.get('/attendance?subject=Math&session_name=Period+1')
        report_positions = [
            report.data.index(f'>{name}</a>'.encode())
            for name in ('alice Student', 'Bob Student', 'Zebra Student')
        ]
        register_positions = [
            register.data.index(f'<strong class="student-name">{name}</strong>'.encode())
            for name in ('alice Student', 'Bob Student', 'Zebra Student')
        ]
        self.assertEqual(report_positions, sorted(report_positions))
        self.assertEqual(register_positions, sorted(register_positions))

    def test_internal_exam_marks_appear_in_filtered_report(self):
        student_id = self.add_student('MARK-001', 'Marks Student')
        self.assertEqual(sign_in(self.client, self.admin['username'], 'TestAdmin!Password123').status_code, 302)
        token = csrf_for(self.client, '/marks')
        response = self.client.post('/marks', data={
            'csrf_token': token,
            'subject': 'Science',
            'exam_type': 'Internal Exam',
            f'marks_{student_id}': '84',
        })
        self.assertEqual(response.status_code, 302)
        report = self.client.get('/report?exam_type=Internal+Exam')
        self.assertEqual(report.status_code, 200)
        self.assertIn(b'class="student-report-card"', report.data)
        self.assertIn(b'Internal Exam', report.data)
        self.assertIn(b'Science', report.data)
        self.assertIn(b'84.0/100', report.data)

    def test_subject_marks_update_overall_status(self):
        student_id = self.add_student('ASSESS-001', 'Assessment Student')
        connection = app_module.get_db_connection()
        connection.execute(
            "UPDATE students SET attendance = 80 WHERE id = ?",
            (student_id,)
        )
        connection.commit()
        connection.close()

        self.assertEqual(sign_in(self.client, self.admin['username'], 'TestAdmin!Password123').status_code, 302)
        response = self.client.post('/marks', data={
            'csrf_token': csrf_for(self.client, '/marks'),
            'subject': 'Math',
            'exam_type': 'Internal Exam',
            f'marks_{student_id}': '35',
        })
        self.assertEqual(response.status_code, 302)

        connection = app_module.get_db_connection()
        student = connection.execute(
            "SELECT marks, marks_assessed, status FROM students WHERE id = ?",
            (student_id,)
        ).fetchone()
        connection.close()
        self.assertEqual(student['marks'], 35)
        self.assertEqual(student['marks_assessed'], 1)
        self.assertEqual(student['status'], 'HIGH RISK')
        self.assertFalse(app_module.should_send_parent_alert({
            'status': 'SAFE',
            'attendance': 90,
            'attended_today': True,
        }))
        self.assertTrue(app_module.should_send_parent_alert({
            'status': 'PENDING',
            'attendance': 80,
            'attended_today': True,
        }))
        self.assertFalse(app_module.should_send_parent_alert({
            'status': 'PENDING',
            'attendance': None,
            'attended_today': True,
        }))

    def test_parent_phone_is_normalized_before_delivery(self):
        self.assertEqual(app_module.normalize_parent_phone('+91 98765 43210'), '+919876543210')
        self.assertEqual(app_module.normalize_parent_phone('9876543210'), '+919876543210')
        self.assertEqual(app_module.normalize_parent_phone('+15555550123'), '+15555550123')

    def test_parent_absence_alert_shows_delivery_status(self):
        student_id = self.add_student('ALERT-001', 'Alert Student')
        connection = app_module.get_db_connection()
        connection.execute(
            "UPDATE students SET parent_phone = '+15555550123' WHERE id = ?",
            (student_id,)
        )
        connection.commit()
        connection.close()
        self.assertEqual(sign_in(self.client, self.admin['username'], 'TestAdmin!Password123').status_code, 302)

        response = self.client.post('/attendance', data={
            'csrf_token': csrf_for(self.client, '/attendance'),
            'date': app_module.date.today().isoformat(),
            'subject': 'Science',
            'session_name': 'Period 1',
            f'attendance_{student_id}': 'absent',
        })
        self.assertEqual(response.status_code, 302)
        self.client.post('/attendance', data={
            'csrf_token': csrf_for(self.client, '/attendance'),
            'date': app_module.date.today().isoformat(),
            'subject': 'Science',
            'session_name': 'Period 1',
            f'attendance_{student_id}': 'absent',
        })

        connection = app_module.get_db_connection()
        notification = connection.execute(
            "SELECT message, delivery_status FROM notifications WHERE student_id = ?",
            (student_id,)
        ).fetchone()
        notification_count = connection.execute(
            "SELECT COUNT(*) FROM notifications WHERE student_id = ?",
            (student_id,)
        ).fetchone()[0]
        connection.close()
        self.assertEqual(notification['delivery_status'], 'not_configured')
        self.assertEqual(notification_count, 1)
        self.assertIn('did not attend Science (Period 1)', notification['message'])
        report = self.client.get('/report')
        self.assertIn(b'Not sent', report.data)
        self.assertIn(b'Twilio not configured', report.data)
        profile = self.client.get(f'/student/{student_id}')
        self.assertIn(b'Twilio not configured', profile.data)

    def test_staff_can_record_parent_alert_for_existing_at_risk_student(self):
        student_id = self.add_student('ALERT-002', 'At Risk Student')
        connection = app_module.get_db_connection()
        connection.execute(
            "UPDATE students SET attendance = 70, status = 'HIGH RISK', "
            "parent_phone = '8105323204' WHERE id = ?",
            (student_id,)
        )
        connection.commit()
        connection.close()

        self.assertEqual(sign_in(self.client, self.admin['username'], 'TestAdmin!Password123').status_code, 302)
        report = self.client.get('/report')
        self.assertIn(b'Send parent alert', report.data)
        response = self.client.post(
            f'/student/{student_id}/parent-alert',
            data={'csrf_token': csrf_for(self.client, '/report')}
        )
        self.assertEqual(response.status_code, 302)

        connection = app_module.get_db_connection()
        notification = connection.execute(
            "SELECT phone, delivery_status FROM notifications WHERE student_id = ?",
            (student_id,)
        ).fetchone()
        connection.close()
        self.assertEqual(notification['phone'], '+918105323204')
        self.assertEqual(notification['delivery_status'], 'not_configured')
        self.assertIn(b'Parent alert recorded but not delivered', self.client.get('/report').data)

    def test_unclassified_marks_are_hidden_without_deleting_legacy_data(self):
        student_id = self.add_student('LEGACY-001', 'Legacy Student')
        connection = app_module.get_db_connection()
        connection.execute(
            "INSERT INTO subject_marks_records (student_id, subject, exam_type, marks) "
            "VALUES (?, 'History', 'Unclassified', 32)",
            (student_id,)
        )
        connection.commit()
        connection.close()

        self.assertEqual(sign_in(self.client, self.admin['username'], 'TestAdmin!Password123').status_code, 302)
        report = self.client.get('/report')
        profile = self.client.get(f'/student/{student_id}')
        self.assertEqual(report.status_code, 200)
        self.assertEqual(profile.status_code, 200)
        self.assertNotIn(b'Unclassified', report.data)
        self.assertNotIn(b'Unclassified', profile.data)
        self.assertNotIn(b'32.0/100', report.data)

        connection = app_module.get_db_connection()
        legacy_mark = connection.execute(
            "SELECT marks FROM subject_marks_records WHERE student_id = ? AND exam_type = 'Unclassified'",
            (student_id,)
        ).fetchone()
        connection.close()
        self.assertEqual(legacy_mark['marks'], 32)


def tearDownModule():
    for suffix in ('', '-wal', '-shm'):
        path = _database_path + suffix
        if os.path.exists(path):
            os.remove(path)


if __name__ == '__main__':
    unittest.main()
