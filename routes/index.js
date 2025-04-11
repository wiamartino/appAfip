const express = require('express');
const router = express.Router();
const certificateController = require('../controllers/certificateController');

router.get('/', (req, res) => {
  res.render('index');
});

router.post('/getCerts', certificateController.generateCerts);
router.post('/getP12', certificateController.generateP12);

module.exports = router;