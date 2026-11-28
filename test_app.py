import unittest, os
from unittest.mock import patch
from urllib.parse import urlparse, parse_qs
from fastapi.testclient import TestClient
import app as a
BASE='https://example.onrender.com'
class Tests(unittest.TestCase):
    def setUp(self):
        self.env=patch.dict(os.environ,dict(OWNER_PASSWORD='a-long-random-password-example',OWNER_CLIENT_ID='ABC123',KITE_API_KEY='testkey',KITE_API_SECRET='testsecret',BACKEND_URL=BASE));self.env.start();self.addCleanup(self.env.stop);a.sessions.clear();a.attempts.clear();self.c=TestClient(a.app,base_url=BASE,follow_redirects=False)
    def unlock(self):
        r=self.c.post('/unlock',data={'password':'a-long-random-password-example'},headers={'origin':BASE});self.assertEqual(r.status_code,303);self.assertIn('HttpOnly',r.headers['set-cookie']);self.assertIn('Secure',r.headers['set-cookie'])
    def state(self):
        r=self.c.post('/connect',headers={'origin':BASE});self.assertEqual(r.status_code,303);self.assertEqual(urlparse(r.headers['location']).hostname,'kite.zerodha.com');return parse_qs(parse_qs(urlparse(r.headers['location']).query)['redirect_params'][0])['state'][0]
    def test_private(self):
        for path in ['/api/account','/api/chart','/kite/callback']:
            self.assertEqual(self.c.get(path).status_code,401)
    def test_wrong_password(self):
        self.assertEqual(self.c.post('/unlock',data={'password':'bad'},headers={'origin':BASE}).status_code,401)
    def test_origin(self):
        self.assertEqual(self.c.post('/unlock',data={'password':'a-long-random-password-example'},headers={'origin':'https://wrong.test'}).status_code,403)
    def test_state(self):
        self.unlock();self.state()
        with patch.object(a,'kite') as k:
            self.assertEqual(self.c.get('/kite/callback?request_token=t&status=success&state=wrong').status_code,400);k.assert_not_called()
    def test_wrong_account(self):
        self.unlock();state=self.state()
        with patch.object(a,'kite',return_value={'user_id':'WRONG','access_token':'secret'}):
            self.assertEqual(self.c.get('/kite/callback',params={'request_token':'t','status':'success','state':state}).status_code,403)
        self.assertFalse(self.c.get('/api/status').json()['linked'])
    def test_link_and_logout(self):
        self.unlock();state=self.state()
        with patch.object(a,'kite',return_value={'user_id':'ABC123','access_token':'secret'}):
            r=self.c.get('/kite/callback',params={'request_token':'t','status':'success','state':state});self.assertEqual(r.status_code,303);self.assertNotIn('secret',r.text)
        self.assertTrue(self.c.get('/api/status').json()['linked']);self.assertEqual(self.c.get('/kite/callback',params={'request_token':'t','status':'success','state':state}).status_code,400)
        self.assertEqual(self.c.post('/logout',headers={'origin':BASE}).status_code,303);self.assertEqual(self.c.get('/api/account').status_code,401)
    def test_account(self):
        self.unlock();state=self.state()
        with patch.object(a,'kite',return_value={'user_id':'ABC123','access_token':'secret'}):self.c.get('/kite/callback',params={'request_token':'t','status':'success','state':state})
        with patch.object(a,'kite',side_effect=[{'user_id':'ABC123','user_name':'Owner','access_token':'secret'},{'equity':{'net':10}},[],{'net':[]},[]]):
            r=self.c.get('/api/account');self.assertEqual(r.status_code,200);self.assertNotIn('secret',r.text);self.assertEqual(r.json()['funds']['equity'],10)
    def test_chart(self):
        self.unlock();state=self.state()
        with patch.object(a,'kite',return_value={'user_id':'ABC123','access_token':'secret'}):self.c.get('/kite/callback',params={'request_token':'t','status':'success','state':state})
        with patch.object(a,'kite',side_effect=[{'NSE:NIFTY 50':{'instrument_token':123,'last_price':10}},{'candles':[['date',9,11,8,10,1]]}]):
            r=self.c.get('/api/chart');self.assertEqual(r.status_code,200);self.assertEqual(r.json()['price'],10)
    def test_no_order_endpoint(self):
        self.assertEqual(self.c.post('/api/orders').status_code,404)
if __name__=='__main__':unittest.main()
