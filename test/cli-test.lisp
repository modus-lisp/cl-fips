;;;; test/cli-test.lisp — the cl-fips-node command's argument handling, in the image.
;;;;
;;;; Calls CL-FIPS.DAEMON:MAIN the way bin/cl-fips-node does, minus the process.  keygen
;;;; and npub write and read a key file in a temporary directory; no node is started.

(defpackage #:cl-fips.cli-test (:use #:cl) (:export #:run))
(in-package #:cl-fips.cli-test)

(defun call (&rest args)
  "MAIN on ARGS => (values exit-code stdout stderr)."
  (let* ((err (make-string-output-stream))
         (code nil)
         (out (with-output-to-string (*standard-output*)
                (let ((*error-output* err)) (setf code (cl-fips.daemon:main args))))))
    (values code out (get-output-stream-string err))))

(defun run ()
  (let ((fails 0))
    (flet ((check (name ok) (format t "  ~:[FAIL~;ok  ~]  ~a~%" ok name) (unless ok (incf fails))))
      (format t "~&=== cl-fips-node command ===~%")
      (dolist (flag '("--help" "-h"))
        (multiple-value-bind (code out) (call flag)
          (check (format nil "~a: usage on stdout, exit 0" flag)
                 (and (eql code 0) (search "usage: cl-fips-node" out)))))
      (multiple-value-bind (code out err) (call "frobnicate")
        (check "an unknown subcommand: usage on stderr, exit 2"
               (and (eql code 2) (string= out "") (search "usage: cl-fips-node" err))))
      (multiple-value-bind (code) (call "run")
        (check "run without CONFIG: exit 2" (eql code 2)))
      (let* ((dir (uiop:ensure-directory-pathname
                   (format nil "/tmp/cl-fips-cli-test-~d/" (random 1000000000 (make-random-state t)))))
             (key (namestring (merge-pathnames "id.key" dir))))
        (ensure-directories-exist dir)
        (unwind-protect
             (multiple-value-bind (code out) (call "keygen" key)
               (check "keygen: npub on stdout, exit 0"
                      (and (eql code 0) (eql 0 (search "npub1" out))))
               (multiple-value-bind (code2 out2) (call "npub" key)
                 (check "npub: the same npub, exit 0" (and (eql code2 0) (string= out out2))))
               (check "keygen over an existing file: exit 1" (eql 1 (call "keygen" key)))
               (check "npub of a missing file: exit 1"
                      (eql 1 (call "npub" (namestring (merge-pathnames "none.key" dir)))))
               (check "run with a missing config: a message, exit 1"
                      (eql 1 (call "run" (namestring (merge-pathnames "none.conf" dir))))))
          (uiop:delete-directory-tree dir :validate t :if-does-not-exist :ignore))))
    (when (plusp fails) (error "cl-fips-node command: ~d failures" fails))
    t))
