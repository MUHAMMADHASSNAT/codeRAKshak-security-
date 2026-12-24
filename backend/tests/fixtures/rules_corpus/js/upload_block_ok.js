const multer = require("multer");
const storage = multer.diskStorage({
  destination: "uploads",
  filename: function (req, file, cb) {
    cb(null, Date.now() + "-" + file.originalname);
  },
});
function onlyImages(req, file, cb) { cb(null, /\.(png|jpe?g)$/i.test(file.originalname)); }
const upload = multer({ storage: storage, fileFilter: onlyImages });
module.exports = upload;
